package main

import (
	"os/exec"
	"runtime"
	"testing"
)

// runInstaller runs a script with install.sh's functions loaded, in an empty
// folder, with nothing of the real system in reach.
func runInstaller(t *testing.T, script string) {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("the installer is for Linux")
	}
	cmd := exec.Command("bash", "-c", `
		source <(sed 's/\r$//; /^need_root$/,$d' install.sh)
		cd "$1"; CFGDIR=$PWD BIN=$PWD/pol MGR=$PWD/poltunnel
		restart_stale_tunnels() { :; }; detect_arch() { echo amd64; }; ip() { :; }; pause() { :; }
		systemctl() { echo "$*" >> systemctl.log; }
		fail() { echo "FAILED: $*"; exit 1; }
	`+script, "bash", t.TempDir())
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}

// A download that fails, is damaged or has no checksum replaces nothing.
func TestInstallerChecksDownloads(t *testing.T) {
	runInstaller(t, `
		curl_dl() { cp "release/$(basename "$1")" "$3" 2>/dev/null; }
		mkdir release
		printf '#!/usr/bin/env bash\necho pol 9\n' > release/pol-linux-amd64
		printf '#!/usr/bin/env bash\nexit 0\n' > release/install.sh
		reject() {
			echo old > pol; echo old > poltunnel
			if do_install; then fail "accepted: $1"; fi
			[ "$(cat pol)$(cat poltunnel)" = oldold ] || fail "replaced something: $1"
			[ -z "$(ls | grep -E '^(pol|poltunnel)\.')" ] || fail "left files behind: $1"
		}
		reject "no checksums"
		(cd release; sha256sum pol-linux-amd64 > SHA256SUMS); reject "menu without checksum"
		(cd release; sha256sum pol-linux-amd64 install.sh > SHA256SUMS); cp release/SHA256SUMS good
		echo x >> release/pol-linux-amd64; reject "damaged pol"
		printf '#!/usr/bin/env bash\necho pol 9\n' > release/pol-linux-amd64
		echo x >> release/install.sh; reject "damaged menu"
		printf '#!/usr/bin/env bash\nexit 0\n' > release/install.sh
		mv release/pol-linux-amd64 away; reject "pol missing"; mv away release/pol-linux-amd64
		do_install || fail "refused a good release"
		cmp pol release/pol-linux-amd64; cmp poltunnel release/install.sh; [ -x pol ] && [ -x poltunnel ] || fail "not executable"
		mv release/pol-linux-amd64 away; do_install || fail "an up to date pol was downloaded again"
		if v_token CHANGE_ME; then fail "took the example's token"; fi
	`)
}

// An address that another tunnel's public port still names is not given to a
// new server; deleting a tunnel takes it out of the ports shared with it.
func TestInstallerSharedServers(t *testing.T) {
	runInstaller(t, `
		d() { printf '[direct]\nrole = "server"\nbind_addr = "0.0.0.0:%s"\nlocal_ip = "10.200.%s.1"\npeer_ip = "10.200.%s.2"\n%s\n' "$2" "$3" "$3" "$4" > "$1.toml"; }
		d one 3090 0 'ports = ["443=10.200.0.2:443|10.200.1.2:443|10.200.10.2:443", "444=10.200.1.2:444", "80"]'
		[ "$(next_tunnel_net)" = 10.200.2 ] || fail "address in use was offered: $(next_tunnel_net)"
		if v_tunnel_ip 10.200.1.2; then fail "address in use was accepted"; fi
		v_tunnel_ip 10.200.1.20 || fail "a free address was refused"
		d two 3091 1 ''
		[ "$(shared_with 10.200.1.2 two)" = one ] || fail "not found: $(shared_with 10.200.1.2 two)"
		[ -z "$(shared_with 10.200.0.2 one)" ] || fail "a tunnel shares with itself"
		rm two.toml; unshare_peer 10.200.1.2
		grep -qxF 'ports = ["443=10.200.0.2:443|10.200.10.2:443", "80"]' one.toml || fail "$(cat one.toml)"
		grep -qx 'restart pol-one.service' systemctl.log || fail "not restarted"
		[ "$(next_tunnel_net)" = 10.200.1 ] || fail "the address was not freed"
	`)
}

// The menu can make a tunnel over IPv6, and one where the Iran server connects
// out; the join code carries either to the Kharej server.
func TestInstallerIPv6AndIranDials(t *testing.T) {
	runInstaller(t, `
		public_ip() { echo 203.0.113.9; }; public_ip6() { echo 2001:db8::9; }; is_private_ip() { return 1; }
		write_service() { :; }; ss() { :; }; gen_token() { printf '%064d\n' 7; }
		has() { grep -qxF -- "$2" "$1" || fail "$1 lacks: $2 -- $(cat "$1")"; }
		code() { grep -oE 'pol://j\.[A-Za-z0-9_-]+' | tail -1; }
		mkdir iran kharej; here=$PWD
		both() { # name, answers on the Iran server
			CFGDIR=$here/iran; c=$(create_direct server <<<"$2" | code); [ -n "$c" ] || fail "$1: no code"
			CFGDIR=$here/kharej; create_from_code direct <<<"$c"$'\n'"$1"$'\ny\n' >/dev/null
		}
		both a $'1\n2\na\n\n\n1\n\ny\n\n8443=443\n\n1\nn\ny\n\n'
		has iran/a.toml 'role = "server"'; has kharej/a.toml 'remote_addr = "[2001:db8::9]:3090"'
		both b $'2\n2\nb\n\n\n1\n\ny\n192.0.2.9\n2001:db8::2\n3095\n9443=443\n\n1\nn\ny\n' # an IPv4 address is refused first
		# IPv6 offers only the carriers that can use it: the second one is gre6
		CFGDIR=$here/iran; create_direct server <<<$'1\n2\nc\n\n\n2\ny\n\n\nn\ny\n\n' >/dev/null; has iran/c.toml 'carrier = "gre6"'; mv iran/c.toml c.done
		# a server without IPv6 is not asked
		(public_ip6() { :; }; create_direct server <<<$'1\nd\n\n\n5\n\ny\n\n\n\nn\ny\n\n' >/dev/null; has iran/d.toml 'carrier = "icmp"'); mv iran/d.toml d.done
		has iran/b.toml 'role = "client"'; has iran/b.toml 'side = "iran"'; has iran/b.toml 'remote_addr = "[2001:db8::2]:3095"'
		has kharej/b.toml 'role = "server"'; has kharej/b.toml 'bind_addr = "0.0.0.0:3095"'; has kharej/b.toml 'side = "kharej"'
		[ "$(tunnel_kind iran/b.toml)/$(tunnel_kind kharej/b.toml)" = "direct server/direct client" ] || fail "sides are mixed up"
		CFGDIR=$here/iran; [ "$(next_direct_port 1)" = 3091 ] || fail "next port $(next_direct_port 1)"
		# written by hand, without "side": the end with public ports is the Iran one
		sed -i /^side/d iran/b.toml; [ "$(tunnel_kind iran/b.toml)" = "direct server" ] || fail "a hand-written one is taken for Kharej"
		if host_fits 192.0.2.1 6 || host_fits 2001:db8::1 4; then fail "wrong address family accepted"; fi
		host_fits a.example 6 && host_fits a.example 4 || fail "a name was refused"
	`)
}
