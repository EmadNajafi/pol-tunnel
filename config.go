package main

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
)

// Config mirrors the Backhaul-style TOML layout: one [server] or one [client] section.
type Config struct {
	Server *ServerConfig
	Client *ClientConfig
	Direct *DirectConfig
}

type Common struct {
	Transport    string // tcp | tcpmux | ws | wsmux | wss | wssmux
	Token        string
	Keepalive    time.Duration
	Nodelay      bool
	Heartbeat    time.Duration
	MuxFrameSize int
	MuxWindow    int // the receive window a mux stream starts with
	MuxMaxWindow int // how far it may grow by itself while the window is the bottleneck
	WebPort      int
	LogLevel     string
	Path         string // websocket path
	TLSCert      string
	TLSKey       string
	TLSSNI       string
	TLSInsecure  bool
	ChannelSize  int
	DialTimeout  time.Duration
	UDPIdle      time.Duration
	Encryption   bool   // wrap the transport in AES-256-GCM after an X25519 handshake
	Congestion   string // TCP congestion control of the tunnel's sockets; "system" leaves it alone
	Performance  string // balance (default), turbo, aggressive or throughput: see performance.go
}

type ServerConfig struct {
	Common
	BindAddr    string
	AcceptUDP   bool
	Ports       []string
	PeerAddr    string // spoof: the client's real ip:port to send replies to
	SpoofSource string // spoof: forge this source IP on outgoing packets (Linux, root)
}

type ClientConfig struct {
	Common
	RemoteAddr     string
	RemoteAddrs    []string // extra backup server addresses; client fails over between them
	EdgeIP         string
	ConnectionPool int
	RetryInterval  time.Duration
	SpoofSource    string // spoof: forge this source IP on outgoing packets (Linux, root)
	ProxyProtocol  bool   // send PROXY protocol v2 to the backend (real visitor IP)
}

// allRemotes is the ordered list of server addresses to try (primary first).
func (c *ClientConfig) allRemotes() []string {
	var out []string
	if c.RemoteAddr != "" {
		out = append(out, c.RemoteAddr)
	}
	out = append(out, c.RemoteAddrs...)
	return out
}

func defaultCommon() Common {
	return Common{
		Transport:    "tcp",
		Keepalive:    75 * time.Second,
		Nodelay:      true,
		Heartbeat:    20 * time.Second,
		MuxFrameSize: 32 * 1024,
		MuxWindow:    512 * 1024,
		MuxMaxWindow: 4 * 1024 * 1024,
		LogLevel:     "info",
		Path:         "/ws",
		TLSInsecure:  true,
		ChannelSize:  2048,
		DialTimeout:  10 * time.Second,
		UDPIdle:      60 * time.Second,
		Congestion:   "bbr",
	}
}

// ---- minimal TOML subset parser: [section], key = "str" | int | bool | ["a","b"] ----

type tomlTable map[string]map[string]any

func parseTOML(path string) (tomlTable, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	out := tomlTable{}
	section := ""
	out[section] = map[string]any{}
	sc := bufio.NewScanner(f)
	lineNo := 0
	pending := "" // accumulates multi-line arrays
	pendingKey := ""
	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(stripComment(sc.Text()))
		if pendingKey != "" {
			pending += " " + line
			if !bracketsBalanced(pending) {
				continue
			}
			v, err := parseValue(pending)
			if err != nil {
				return nil, fmt.Errorf("line %d: %v", lineNo, err)
			}
			out[section][pendingKey] = v
			pendingKey, pending = "", ""
			continue
		}
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.TrimSpace(line[1 : len(line)-1])
			if out[section] == nil {
				out[section] = map[string]any{}
			}
			continue
		}
		eq := strings.Index(line, "=")
		if eq < 0 {
			return nil, fmt.Errorf("line %d: expected key = value", lineNo)
		}
		key := strings.TrimSpace(line[:eq])
		val := strings.TrimSpace(line[eq+1:])
		if strings.HasPrefix(val, "[") && !bracketsBalanced(val) {
			pendingKey, pending = key, val
			continue
		}
		v, err := parseValue(val)
		if err != nil {
			return nil, fmt.Errorf("line %d: %v", lineNo, err)
		}
		out[section][key] = v
	}
	if pendingKey != "" {
		return nil, fmt.Errorf("unterminated array for key %q", pendingKey)
	}
	return out, sc.Err()
}

func stripComment(s string) string {
	inStr := false
	for i, c := range s {
		switch c {
		case '"':
			inStr = !inStr
		case '#':
			if !inStr {
				return s[:i]
			}
		}
	}
	return s
}

func bracketsBalanced(s string) bool {
	depth, inStr := 0, false
	for _, c := range s {
		switch {
		case c == '"':
			inStr = !inStr
		case c == '[' && !inStr:
			depth++
		case c == ']' && !inStr:
			depth--
		}
	}
	return depth == 0
}

func parseValue(v string) (any, error) {
	v = strings.TrimSpace(v)
	switch {
	case strings.HasPrefix(v, "\""):
		s, err := strconv.Unquote(v)
		if err != nil {
			return nil, fmt.Errorf("bad string %s", v)
		}
		return s, nil
	case v == "true":
		return true, nil
	case v == "false":
		return false, nil
	case strings.HasPrefix(v, "["):
		inner := strings.TrimSpace(v[1 : len(v)-1])
		var items []string
		for inner != "" {
			inner = strings.TrimLeft(inner, " \t,")
			if inner == "" {
				break
			}
			if inner[0] != '"' {
				return nil, fmt.Errorf("arrays may contain only strings")
			}
			end := strings.Index(inner[1:], "\"")
			if end < 0 {
				return nil, fmt.Errorf("unterminated string in array")
			}
			items = append(items, inner[1:end+1])
			inner = inner[end+2:]
		}
		return items, nil
	default:
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return nil, fmt.Errorf("unsupported value %q", v)
		}
		return n, nil
	}
}

// ---- typed accessors ----

type section map[string]any

func (s section) str(k string, d string) string {
	if v, ok := s[k].(string); ok {
		return v
	}
	return d
}
func (s section) num(k string, d int) int {
	if v, ok := s[k].(int64); ok {
		return int(v)
	}
	return d
}
func (s section) boolean(k string, d bool) bool {
	if v, ok := s[k].(bool); ok {
		return v
	}
	return d
}
func (s section) secs(k string, d time.Duration) time.Duration {
	if v, ok := s[k].(int64); ok {
		return time.Duration(v) * time.Second
	}
	return d
}

func loadCommon(s section) Common {
	c := defaultCommon()
	// the performance profile sets the starting values; explicit keys below win
	c.Performance = strings.ToLower(s.str("performance", ""))
	if p, err := perfFor(c.Performance); err == nil {
		c.MuxWindow, c.MuxFrameSize, c.Nodelay, c.ChannelSize = p.MuxWindow, p.MuxFrameSize, p.Nodelay, p.ChannelSize
		c.MuxMaxWindow = p.MuxMaxWindow
	}
	c.Transport = strings.ToLower(s.str("transport", c.Transport))
	c.Token = s.str("token", "")
	c.Keepalive = s.secs("keepalive_period", c.Keepalive)
	c.Nodelay = s.boolean("nodelay", c.Nodelay)
	c.Heartbeat = s.secs("heartbeat", c.Heartbeat)
	c.MuxFrameSize = s.num("mux_framesize", c.MuxFrameSize)
	c.MuxWindow = s.num("mux_window", c.MuxWindow)
	c.MuxMaxWindow = s.num("mux_max_window", c.MuxMaxWindow)
	c.WebPort = s.num("web_port", 0)
	c.LogLevel = s.str("log_level", c.LogLevel)
	c.Path = s.str("path", c.Path)
	c.TLSCert = s.str("tls_cert", "")
	c.TLSKey = s.str("tls_key", "")
	c.TLSSNI = s.str("tls_sni", "")
	c.TLSInsecure = s.boolean("tls_insecure", c.TLSInsecure)
	c.ChannelSize = s.num("channel_size", c.ChannelSize)
	c.DialTimeout = s.secs("dial_timeout", c.DialTimeout)
	c.UDPIdle = s.secs("udp_idle_timeout", c.UDPIdle)
	c.Encryption = s.boolean("encryption", false)
	c.Congestion = strings.ToLower(s.str("congestion", c.Congestion))
	if c.MuxFrameSize < 1024 || c.MuxFrameSize > 65535 {
		c.MuxFrameSize = 32 * 1024
	}
	if c.MuxWindow < c.MuxFrameSize*2 {
		c.MuxWindow = c.MuxFrameSize * 2
	}
	// an explicit mux_window above the profile's limit raises the limit with it
	if c.MuxMaxWindow < c.MuxWindow {
		c.MuxMaxWindow = c.MuxWindow
	}
	if c.Heartbeat < time.Second {
		c.Heartbeat = time.Second
	}
	// Zero or negative values here break things silently or crash: a 0
	// channel_size drops every pooled data conn (and a negative one panics in
	// make), a 0 udp_idle_timeout/dial_timeout times out every UDP read/dial.
	if c.ChannelSize < 1 {
		c.ChannelSize = defaultCommon().ChannelSize
	}
	if c.DialTimeout <= 0 {
		c.DialTimeout = defaultCommon().DialTimeout
	}
	if c.UDPIdle <= 0 {
		c.UDPIdle = defaultCommon().UDPIdle
	}
	return c
}

// ---- key / type check ----

// What each key must be. The typed accessors fall back to the default when a
// value has another type, so without this check `encryption = "true"` (a
// string) silently left the tunnel unencrypted.
const (
	kStr  = "a quoted string"
	kInt  = "a number"
	kBool = "true or false"
	kArr  = "a list of strings"
)

var commonKeys = map[string]string{
	"transport": kStr, "token": kStr, "keepalive_period": kInt, "nodelay": kBool, "heartbeat": kInt,
	"mux_framesize": kInt, "mux_window": kInt, "mux_max_window": kInt, "web_port": kInt, "log_level": kStr, "path": kStr,
	"tls_cert": kStr, "tls_key": kStr, "tls_sni": kStr, "tls_insecure": kBool, "channel_size": kInt,
	"dial_timeout": kInt, "udp_idle_timeout": kInt, "encryption": kBool, "performance": kStr, "congestion": kStr,
}

var sectionKeys = map[string]map[string]string{
	"server": {"bind_addr": kStr, "accept_udp": kBool, "peer_addr": kStr, "spoof_source": kStr, "ports": kArr},
	"client": {"remote_addr": kStr, "remote_addrs": kArr, "edge_ip": kStr, "spoof_source": kStr,
		"proxy_protocol": kBool, "connection_pool": kInt, "retry_interval": kInt},
	"direct": {"role": kStr, "side": kStr, "bind_addr": kStr, "remote_addr": kStr, "token": kStr, "tun_name": kStr,
		"local_ip": kStr, "peer_ip": kStr, "mtu": kInt, "carrier": kStr, "spoof_source": kStr,
		"spoof_peer_ip": kStr, "sni_domain": kStr, "paths": kInt, "auto_mtu": kBool,
		"log_level": kStr, "ports": kArr, "accept_udp": kBool, "port_protocol": kStr, "congestion": kStr,
		"mss_clamp": kInt, "fec_data": kInt, "fec_parity": kInt, "web_port": kInt},
}

// checkTypes rejects a value of the wrong type and warns about a key it does
// not know (a typo would otherwise be ignored without a word).
func checkTypes(t tomlTable) error {
	for name, keys := range sectionKeys {
		for k, v := range t[name] {
			want, ok := keys[k]
			if !ok && name != "direct" {
				want, ok = commonKeys[k]
			}
			if !ok {
				logf("warn", "config: unknown key %q in [%s] is ignored (typo?)", k, name)
				continue
			}
			var good bool
			switch v.(type) {
			case string:
				good = want == kStr
			case int64:
				good = want == kInt
			case bool:
				good = want == kBool
			case []string:
				good = want == kArr
			}
			if !good {
				return fmt.Errorf("[%s] %s must be %s", name, k, want)
			}
		}
	}
	return nil
}

// configWarnings lists settings that work but should not be left as they are.
func configWarnings(cfg *Config) []string {
	var out []string
	tokens := map[string]bool{}
	if cfg.Server != nil {
		tokens[cfg.Server.Token] = true
		if (cfg.Server.TLSCert == "") != (cfg.Server.TLSKey == "") {
			out = append(out, "only one of tls_cert and tls_key is set, so neither is used: a self-signed certificate takes their place")
		}
	}
	if c := cfg.Client; c != nil {
		tokens[c.Token] = true
		if strings.HasPrefix(c.Transport, "wss") && c.TLSInsecure && !c.Encryption {
			out = append(out, "wss accepts any certificate here (tls_insecure) and encryption is off: someone on the route could read the tunnel — set encryption = true on both servers")
		}
	}
	if cfg.Direct != nil {
		tokens[cfg.Direct.Token] = true
	}
	for t := range tokens {
		if strings.EqualFold(strings.TrimSpace(t), "CHANGE_ME") {
			out = append(out, "the token is still the example's, which everybody knows: make one with \"pol -gen-token\" and put it on both servers")
		}
	}
	return out
}

func LoadConfig(path string) (*Config, error) {
	t, err := parseTOML(path)
	if err != nil {
		return nil, err
	}
	if err := checkTypes(t); err != nil {
		return nil, err
	}
	cfg := &Config{}
	if s, ok := t["server"]; ok {
		sec := section(s)
		sc := &ServerConfig{Common: loadCommon(sec)}
		sc.BindAddr = sec.str("bind_addr", "0.0.0.0:3080")
		sc.AcceptUDP = sec.boolean("accept_udp", false)
		sc.PeerAddr = sec.str("peer_addr", "")
		sc.SpoofSource = sec.str("spoof_source", "")
		if p, ok := sec["ports"].([]string); ok {
			sc.Ports = p
		}
		// -check and startup must reject the same invalid mappings
		if _, err := ParsePorts(sc.Ports); err != nil {
			return nil, err
		}
		cfg.Server = sc
	}
	if s, ok := t["client"]; ok {
		sec := section(s)
		cc := &ClientConfig{Common: loadCommon(sec)}
		cc.RemoteAddr = sec.str("remote_addr", "")
		if arr, ok := sec["remote_addrs"].([]string); ok {
			cc.RemoteAddrs = arr
		}
		cc.EdgeIP = sec.str("edge_ip", "")
		cc.SpoofSource = sec.str("spoof_source", "")
		cc.ProxyProtocol = sec.boolean("proxy_protocol", false)
		pool := 8
		if p, err := perfFor(cc.Performance); err == nil {
			pool = p.Pool
		}
		cc.ConnectionPool = sec.num("connection_pool", pool)
		cc.RetryInterval = sec.secs("retry_interval", 3*time.Second)
		if cc.ConnectionPool < 1 {
			cc.ConnectionPool = 1
		}
		if len(cc.allRemotes()) == 0 {
			return nil, fmt.Errorf("client needs remote_addr (or remote_addrs)")
		}
		cfg.Client = cc
	}
	if s, ok := t["direct"]; ok {
		sec := section(s)
		d := &DirectConfig{
			Role:       strings.ToLower(sec.str("role", "")),
			BindAddr:   sec.str("bind_addr", "0.0.0.0:3090"),
			RemoteAddr: sec.str("remote_addr", ""),
			Token:      sec.str("token", ""),
			TunName:    sec.str("tun_name", "pol0"),
			LocalIP:    sec.str("local_ip", ""),
			PeerIP:     sec.str("peer_ip", ""),
			MTU:        sec.num("mtu", 1400),

			Carrier:     strings.ToLower(sec.str("carrier", "udp")),
			SpoofSource: sec.str("spoof_source", ""),
			SpoofPeerIP: sec.str("spoof_peer_ip", ""),
			SNIDomain:   sec.str("sni_domain", ""),
			Paths:       sec.num("paths", 1),
			AutoMTU:     sec.boolean("auto_mtu", true),
			LogLevel:    sec.str("log_level", "info"),

			Congestion: strings.ToLower(sec.str("congestion", "bbr")),
			MSSClamp:   sec.num("mss_clamp", 0),
			FECData:    sec.num("fec_data", 0),
			FECParity:  sec.num("fec_parity", 0),
			WebPort:    sec.num("web_port", 0),
		}
		if err := loadDirectPorts(d, sec); err != nil {
			return nil, err
		}
		if s := (fecScheme{d.FECData, d.FECParity}); s != (fecScheme{}) && !s.valid() {
			return nil, fmt.Errorf("direct: set both fec_data (1..%d) and fec_parity (1..%d), for example 10 and 3, or neither", fecMaxData, fecMaxParity)
		}
		if d.MSSClamp < -1 || d.MSSClamp > 0 && (d.MSSClamp < 500 || d.MSSClamp > 9000) {
			return nil, fmt.Errorf("direct.mss_clamp must be 0 (automatic), -1 (off) or 500..9000")
		}
		switch d.Carrier {
		case "udp", "icmp", "pck", "gre", "grekey", "gretap", "ipip", "gre6", "fou", "gue":
			// no carrier-specific required field
		case "spoof":
			if net.ParseIP(d.SpoofSource).To4() == nil {
				return nil, fmt.Errorf("direct carrier \"spoof\" needs spoof_source = an IPv4 address to forge")
			}
		case "sni":
			if d.SNIDomain == "" {
				return nil, fmt.Errorf("direct carrier \"sni\" needs sni_domain = a domain to name in the TLS ClientHello (one your route already reaches)")
			}
		case "tcp", "tcpmux", "ws", "wsmux", "wss", "wssmux", "spoofmux", "kcp", "quic":
			return nil, fmt.Errorf("direct.carrier %q: reliable/stream carriers are refused on purpose (IP packets inside a reliable stream collapse under loss); use udp, spoof, pck, sni, icmp or one of the GRE family", d.Carrier)
		default:
			return nil, fmt.Errorf("direct.carrier must be one of udp, spoof, pck, sni, icmp, gre, grekey, gretap, ipip, gre6, fou, gue; got %q", d.Carrier)
		}
		if d.SpoofSource != "" && d.Carrier != "spoof" {
			return nil, fmt.Errorf("direct.spoof_source only applies to carrier = \"spoof\"")
		}
		if d.SNIDomain != "" && d.Carrier != "sni" {
			return nil, fmt.Errorf("direct.sni_domain only applies to carrier = \"sni\"")
		}
		if d.SpoofPeerIP != "" && net.ParseIP(d.SpoofPeerIP).To4() == nil {
			return nil, fmt.Errorf("direct.spoof_peer_ip %q is not an IPv4 address", d.SpoofPeerIP)
		}
		if d.Paths < 1 || d.Paths > directMaxPaths {
			return nil, fmt.Errorf("direct.paths must be 1..%d", directMaxPaths)
		}
		if many, gre := greCarriers[d.Carrier]; gre {
			if d.Paths > 1 && !many {
				return nil, fmt.Errorf("direct: carrier %q has nothing in its packets to tell paths apart, so paths must be 1 (grekey, fou and gue can have more)", d.Carrier)
			}
			if net.ParseIP(d.LocalIP).To4() == nil || net.ParseIP(d.PeerIP).To4() == nil {
				return nil, fmt.Errorf("direct: carrier %q needs IPv4 addresses in local_ip and peer_ip", d.Carrier)
			}
		}
		if d.MTU < 576 || d.MTU > 65535-directOverhead {
			return nil, fmt.Errorf("direct.mtu must be 576..%d", 65535-directOverhead)
		}
		if d.Role != "server" && d.Role != "client" {
			return nil, fmt.Errorf("direct.role must be \"server\" or \"client\"")
		}
		// which server this is matters to the menu only: either side may listen
		if side := sec.str("side", ""); side != "" && side != "iran" && side != "kharej" {
			return nil, fmt.Errorf("direct.side must be \"iran\" or \"kharej\"; got %q", side)
		}
		if d.Token == "" {
			return nil, fmt.Errorf("direct.token is required")
		}
		if d.LocalIP == "" || d.PeerIP == "" {
			return nil, fmt.Errorf("direct needs local_ip and peer_ip (point-to-point tunnel addresses)")
		}
		if d.Role == "client" && d.RemoteAddr == "" {
			return nil, fmt.Errorf("direct client needs remote_addr")
		}
		portOf := d.BindAddr
		if d.Role == "client" {
			portOf = d.RemoteAddr
		}
		if _, ps, err := net.SplitHostPort(portOf); err == nil {
			if p, err := strconv.Atoi(ps); err == nil && p+d.Paths-1 > 65535 {
				return nil, fmt.Errorf("direct: paths = %d needs ports %d..%d, past 65535", d.Paths, p, p+d.Paths-1)
			}
		}
		if err := checkDirectPorts(d); err != nil {
			return nil, err
		}
		cfg.Direct = d
	}
	if cfg.Server == nil && cfg.Client == nil && cfg.Direct == nil {
		return nil, fmt.Errorf("config needs a [server], [client] or [direct] section")
	}
	for _, c := range []*Common{commonOf(cfg.Server), commonOf2(cfg.Client)} {
		if c == nil {
			continue
		}
		if c.Token == "" {
			return nil, fmt.Errorf("token is required (generate one with: pol -gen-token)")
		}
		if !validTransport(c.Transport) {
			return nil, fmt.Errorf("unknown transport %q", c.Transport)
		}
		if _, err := perfFor(c.Performance); err != nil {
			return nil, err
		}
	}
	return cfg, nil
}

func commonOf(s *ServerConfig) *Common {
	if s == nil {
		return nil
	}
	return &s.Common
}
func commonOf2(c *ClientConfig) *Common {
	if c == nil {
		return nil
	}
	return &c.Common
}

func validTransport(t string) bool {
	switch t {
	case "tcp", "tcpmux", "ws", "wsmux", "wss", "wssmux", "spoof", "spoofmux":
		return true
	}
	return false
}

func isMux(t string) bool { return strings.HasSuffix(t, "mux") }
