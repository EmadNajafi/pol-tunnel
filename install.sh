#!/usr/bin/env bash
# pol — interactive installer & tunnel manager.
#
#   curl -fsSL https://raw.githubusercontent.com/EmadNajafi/pol-tunnel/main/install.sh | sudo bash
#   curl -fsSL https://github.com/EmadNajafi/pol-tunnel/releases/latest/download/install.sh | sudo bash   # where raw.githubusercontent.com is blocked (Iran)
#
# Run that way it installs or updates pol and the `poltunnel` menu first, then
# opens the menu. `... | sudo bash -s -- update` updates without the menu.
#
# (Not `sudo bash <(curl ...)`: sudo closes the /dev/fd pipe, so bash reports
# "/dev/fd/63: No such file or directory".)
#
# Manages one or more tunnels, each as a systemd service pol-<name>.service with
# its config at /etc/pol/<name>.toml. Needs root (Linux).
set -euo pipefail
# Files this script creates hold tunnel tokens: private from the moment they
# exist (binaries and unit files get their modes set explicitly below).
umask 077

REPO="EmadNajafi/pol-tunnel"
BIN="/usr/local/bin/pol"
MGR="/usr/local/bin/poltunnel"
CFGDIR="/etc/pol"
VERSION_TAG="latest"
# The same script, attached to every release. It comes from github.com, which
# is reachable from networks that block raw.githubusercontent.com (Iran).
REL_URL="https://github.com/$REPO/releases/latest/download/install.sh"

# Downloads with timeouts, so a slow or blocked network fails with a message
# instead of hanging the installer (which looks like a freeze). The connect
# timeout covers the TLS handshake too, where a filtered host usually stalls.
curl_dl() { curl --proto '=https' -fsSL --connect-timeout 15 --max-time 180 "$@"; }

# latest_tag prints the newest release tag (e.g. v0.3.2), read from the
# redirect of /releases/latest; empty when it cannot be told.
latest_tag() {
  curl -fsSI --connect-timeout 10 --max-time 20 -o /dev/null -w '%{redirect_url}' \
    "https://github.com/$REPO/releases/latest" 2>/dev/null | sed -n 's#.*/tag/##p'
}

C_RESET=$'\e[0m'; C_B=$'\e[1m'; C_GRN=$'\e[32m'; C_YEL=$'\e[33m'; C_RED=$'\e[31m'; C_CYN=$'\e[36m'; C_DIM=$'\e[2m'

say()  { printf '%s\n' "$*"; }
ok()   { printf '%s✓%s %s\n' "$C_GRN" "$C_RESET" "$*"; }
warn() { printf '%s!%s %s\n' "$C_YEL" "$C_RESET" "$*"; }
err()  { printf '%s✗%s %s\n' "$C_RED" "$C_RESET" "$*" >&2; }
hr()   { printf '%s────────────────────────────────────────────%s\n' "$C_DIM" "$C_RESET"; }

need_root() { [ "$(id -u)" -eq 0 ] || { err "run as root (sudo)"; exit 1; }; }

pause() { read -rp "$(printf '\n%spress Enter to continue%s ' "$C_DIM" "$C_RESET")" _; }

detect_arch() {
  case "$(uname -m)" in
    x86_64|amd64) echo amd64 ;;
    aarch64|arm64) echo arm64 ;;
    *) err "unsupported arch $(uname -m)"; exit 1 ;;
  esac
}

gen_token() {
  local t
  if [ -x "$BIN" ]; then t="$("$BIN" -gen-token)" || return 1; else t="$(openssl rand -hex 32)" || return 1; fi
  if ! [[ "$t" =~ ^[0-9a-f]{64}$ ]]; then err "could not make a token"; return 1; fi
  printf '%s\n' "$t"
}

# ---------- install / update ----------

# verify_asset <SHA256SUMS> <name> <file> — the file is exactly the released one
verify_asset() {
  local want got
  want="$(awk -v f="$2" '$2==f || $2=="*"f {print $1}' "$1")"
  got="$(sha256sum "$3" | awk '{print $1}')"
  [[ "$want" =~ ^[0-9a-f]{64}$ ]] && [ "$want" = "$got" ]
}

# do_install brings pol and the `poltunnel` menu to the newest release. Both are
# downloaded and checked before either is replaced, so a download that fails or
# is damaged changes nothing, and the menu always fits the program. Everything
# comes from github.com (raw.githubusercontent.com is blocked in Iran).
# Runs in a subshell, so its temporary files go away however it ends.
do_install() (
  local arch base sums="" menu="" tmp="" new=""
  arch="$(detect_arch)" || return 1
  if [ "$VERSION_TAG" = latest ]; then
    base="https://github.com/$REPO/releases/latest/download"
  else
    base="https://github.com/$REPO/releases/download/$VERSION_TAG"
  fi
  trap 'rm -f -- "$sums" "$menu" "$tmp"' EXIT
  sums="$(mktemp)" || return 1
  # next to their targets: same filesystem (the replace is atomic, safe while
  # a service or this very menu runs the old one), and not on a noexec /tmp
  menu="$(mktemp "$MGR.XXXXXX")" || return 1
  if ! curl_dl "$base/SHA256SUMS" -o "$sums" || ! curl_dl "$base/install.sh" -o "$menu"; then
    err "download failed from github.com (timed out or unreachable) — nothing was changed"; return 1
  fi
  if ! verify_asset "$sums" install.sh "$menu" || ! bash -n "$menu" 2>/dev/null; then
    err "the downloaded menu does not match the release's checksum — nothing was changed"; return 1
  fi
  if [ -x "$BIN" ] && verify_asset "$sums" "pol-linux-$arch" "$BIN"; then
    ok "pol is up to date ($("$BIN" -version))"
  else
    say "downloading pol ($arch) ..."
    tmp="$(mktemp "$BIN.XXXXXX")" || return 1
    if ! curl_dl "$base/pol-linux-$arch" -o "$tmp"; then
      err "download failed from $base/pol-linux-$arch — nothing was changed"; return 1
    fi
    if ! verify_asset "$sums" "pol-linux-$arch" "$tmp"; then
      err "the downloaded pol does not match the release's checksum — nothing was changed"; return 1
    fi
    chmod 0755 "$tmp"
    if ! "$tmp" -version >/dev/null 2>&1; then
      err "the downloaded pol does not run on this server — nothing was changed"; return 1
    fi
    new=1
  fi
  chmod 0755 "$menu"
  if [ -n "$new" ]; then
    mv -f "$tmp" "$BIN" || return 1
    ok "installed $("$BIN" -version) at $BIN (checksum verified)"
  fi
  mv -f "$menu" "$MGR" || return 1
  ok "menu command installed — just run:  poltunnel"
  mkdir -p "$CFGDIR" || return 1
  restart_stale_tunnels
)

# stale_tunnels prints the tunnels whose running process still executes a pol
# binary that has since been replaced (the kernel marks its exe "(deleted)").
# An update swaps the file but a running service keeps the old code until it
# is restarted.
stale_tunnels() {
  local n pid
  for n in $(list_names); do
    pid="$(systemctl show -p MainPID --value "pol-$n.service" 2>/dev/null || true)"
    [ -n "$pid" ] && [ "$pid" != 0 ] || continue
    case "$(readlink "/proc/$pid/exe" 2>/dev/null || true)" in
      *"(deleted)") printf '%s\n' "$n" ;;
    esac
  done
}

# restart_stale_tunnels restarts tunnels still running an old binary. On a
# terminal it asks first (a restart drops the tunnel's connections for a
# moment); the non-interactive `update` just does it.
restart_stale_tunnels() {
  local stale n
  stale="$(stale_tunnels | tr '\n' ' ')"
  [ -n "${stale// /}" ] || return 0
  warn "still running the previous pol version: $stale"
  if [ -t 0 ] && ! ask_yn "restart them now to use $("$BIN" -version 2>/dev/null)? [Y/n]:" y; then
    warn "not restarted — they keep the old version until you restart them (Manage a tunnel -> Restart)"
    return 0
  fi
  for n in $stale; do
    if systemctl restart "pol-$n.service" >/dev/null 2>&1; then ok "restarted tunnel '$n'"; else warn "could not restart tunnel '$n'"; fi
  done
}

# next_web_port prints the first status-panel port from 2060 up that no
# existing tunnel config uses, so two tunnels on one server do not clash.
next_web_port() {
  local p=2060
  while grep -qsE "^web_port *= *$p\$" "$CFGDIR"/*.toml 2>/dev/null; do p=$((p + 1)); done
  printf '%s' "$p"
}

ensure_installed() { [ -x "$BIN" ] || { warn "pol is not installed yet"; do_install; }; }


write_service() {
  local name=$1
  cat > "/etc/systemd/system/pol-$name.service" <<EOF
[Unit]
Description=pol tunnel ($name)
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=$BIN -c $CFGDIR/$name.toml
Restart=always
RestartSec=3
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
EOF
  chmod 644 "/etc/systemd/system/pol-$name.service"
  systemctl daemon-reload
  # forget a failed state left by an earlier tunnel of the same name
  systemctl reset-failed "pol-$name.service" >/dev/null 2>&1 || true
  if ! systemctl enable --now "pol-$name.service" >/dev/null 2>&1; then
    err "service pol-$name failed to start — see: journalctl -u pol-$name -n 30"
    return 1
  fi
  # `enable --now` succeeds even when pol exits right away (bad config, port
  # already in use): look again after a moment and show why
  sleep 1.5
  if [ "$(systemctl is-active "pol-$name.service" 2>/dev/null || true)" != active ]; then
    err "pol-$name started and stopped again:"
    journalctl -u "pol-$name.service" --no-pager -n 5 -o cat 2>/dev/null | sed 's/^/    /' >&2 || true
    return 1
  fi
}

# remove_tunnel deletes a tunnel's service, config and any leftovers, so the
# same name can be created again cleanly.
remove_tunnel() {
  local n=$1
  systemctl disable --now "pol-$n.service" >/dev/null 2>&1 || true
  rm -f "/etc/systemd/system/pol-$n.service" "$CFGDIR/$n.toml"
  systemctl daemon-reload
  systemctl reset-failed "pol-$n.service" >/dev/null 2>&1 || true
  # a direct tunnel's interface, if its process was killed before it could remove it
  if ip link show "pol-$n" >/dev/null 2>&1; then ip link del "pol-$n" >/dev/null 2>&1 || true; fi
}

valid_name() { [[ "$1" =~ ^[a-zA-Z0-9_-]+$ ]]; }

# =====================================================================
#  Interface: screens, prompts that re-ask instead of aborting, wizards
# =====================================================================

# colours off when asked (NO_COLOR) or when the output is not a terminal
if [ -n "${NO_COLOR:-}" ] || [ ! -t 1 ]; then
  C_RESET=""; C_B=""; C_GRN=""; C_YEL=""; C_RED=""; C_CYN=""; C_DIM=""
fi

ui_width() {
  local c; c="$(tput cols 2>/dev/null || echo 80)"
  [[ "$c" =~ ^[0-9]+$ ]] || c=80
  if [ "$c" -gt 78 ]; then c=78; fi
  if [ "$c" -lt 60 ]; then c=60; fi
  printf '%s' "$c"
}
rep() { local i out=""; for ((i = 0; i < $2; i++)); do out+="$1"; done; printf '%s' "$out"; }
hr() { printf '%s%s%s\n' "$C_DIM" "$(rep ─ "$(ui_width)")" "$C_RESET"; }
section() { printf '\n%s%s%s\n' "$C_B" "$1" "$C_RESET"; }
kv() { printf '  %s%-10s%s %s\n' "$C_DIM" "$1" "$C_RESET" "$2"; }
hint() { printf '  %s%s%s\n' "$C_DIM" "$*" "$C_RESET"; }
pause() { local _x; read -rp "$(printf '\n%spress Enter to continue%s ' "$C_DIM" "$C_RESET")" _x || true; }

banner() {
  local w inner left right pad
  w="$(ui_width)"; inner=$((w - 2))
  left="  pol tunnel manager"
  right="$([ -x "$BIN" ] && "$BIN" -version 2>/dev/null || echo 'not installed')  "
  pad=$((inner - ${#left} - ${#right})); if [ "$pad" -lt 1 ]; then pad=1; fi
  printf '%s╭%s╮%s\n' "$C_CYN" "$(rep ─ "$inner")" "$C_RESET"
  printf '%s│%s%s%s%s%*s%s%s%s│%s\n' "$C_CYN" "$C_RESET" "$C_B" "$left" "$C_RESET" "$pad" "" "$C_DIM" "$right" "$C_CYN" "$C_RESET"
  printf '%s╰%s╯%s\n' "$C_CYN" "$(rep ─ "$inner")" "$C_RESET"
}

# ask_yn "prompt" <default y|n> -> returns 0 (yes) / 1 (no)
ask_yn() {
  local p=$1 d=$2 a
  read -rp "$p " a || a=""
  a=${a:-$d}
  [[ "${a,,}" == y* ]]
}

# ask <var> <prompt> [default] [validator]  — asks again until the validator
# accepts the answer (it prints why not). Fails only when input ends.
ask() {
  local __var=$1 __prompt=$2 __def=${3:-} __val=${4:-} __ans
  while true; do
    if [ -n "$__def" ]; then
      read -rp "$(printf '  %s [%s%s%s]: ' "$__prompt" "$C_CYN" "$__def" "$C_RESET")" __ans || return 1
    else
      read -rp "  $__prompt: " __ans || return 1
    fi
    __ans="${__ans#"${__ans%%[![:space:]]*}"}"; __ans="${__ans%"${__ans##*[![:space:]]}"}"
    __ans=${__ans:-$__def}
    if [ -z "$__val" ] || "$__val" "$__ans"; then
      printf -v "$__var" '%s' "$__ans"
      return 0
    fi
  done
}

# choose <var> <default number> "key|label|description" ...  — a numbered list
# with a line of explanation each; asks again on anything that is not a number
# from the list.
choose() {
  local __var=$1 __def=$2; shift 2
  local __i=1 __o __k __l __d __ans
  for __o in "$@"; do
    IFS='|' read -r __k __l __d <<<"$__o"
    printf '   %s%2d)%s %-11s %s%s%s\n' "$C_CYN" "$__i" "$C_RESET" "$__l" "$C_DIM" "$__d" "$C_RESET"
    __i=$((__i + 1))
  done
  while true; do
    read -rp "$(printf '  choice [%s%s%s]: ' "$C_CYN" "$__def" "$C_RESET")" __ans || return 1
    __ans=${__ans:-$__def}
    if [[ "$__ans" =~ ^[0-9]+$ ]] && [ "$__ans" -ge 1 ] && [ "$__ans" -le $# ]; then
      __o="${!__ans}"
      printf -v "$__var" '%s' "${__o%%|*}"
      return 0
    fi
    err "choose a number from 1 to $#"
  done
}

# ---- validators (print the reason, return 1) ----
v_port() {
  if [[ "$1" =~ ^[0-9]+$ ]] && [ "$1" -ge 1 ] && [ "$1" -le 65535 ]; then return 0; fi
  err "enter a port number from 1 to 65535"; return 1
}
v_free_port() {
  v_port "$1" || return 1
  if ss -ltnH 2>/dev/null | awk '{print $4}' | grep -qE "[:.]$1\$"; then
    err "port $1 is already in use on this server — pick another"; return 1
  fi
}
v_num() { if [[ "$1" =~ ^[0-9]+$ ]]; then return 0; fi; err "enter a number"; return 1; }
v_hostport() {
  if [[ "$1" =~ ^[^[:space:]:]+:[0-9]+$ || "$1" =~ ^\[[0-9a-fA-F:]+\]:[0-9]+$ ]]; then return 0; fi
  err "enter it as ADDRESS:PORT, for example 203.0.113.10:3080"; return 1
}
v_host() {
  if [[ "$1" =~ ^[A-Za-z0-9.:-]+$ ]]; then return 0; fi
  err "enter an IP address or a domain name"; return 1
}
v_ipv4() {
  if [[ "$1" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then return 0; fi
  err "enter an IPv4 address, for example 10.200.0.1"; return 1
}
v_token() {
  if [ "${1,,}" != change_me ] && [[ "$1" =~ ^[A-Za-z0-9._~+/=-]{8,}$ ]]; then return 0; fi
  err "paste the token from the server (at least 8 characters, no spaces or quotes)"; return 1
}
v_new_name() {
  if ! valid_name "$1"; then err "use letters, digits, _ or - only"; return 1; fi
  if [ -f "$CFGDIR/$1.toml" ]; then err "a tunnel named '$1' already exists — pick another name"; return 1; fi
}
v_new_direct_name() {
  v_new_name "$1" || return 1
  # the interface is named pol-<name>, and Linux allows 15 characters
  if [ ${#1} -gt 11 ]; then err "a direct tunnel's name can be at most 11 characters (it names the interface pol-$1)"; return 1; fi
}
v_portmap() {
  # (in a bracket expression "]" must come first to be literal)
  if [[ "$1" =~ ^[][0-9A-Za-z.:=-]+$ ]] && [[ "$1" =~ [0-9] ]]; then return 0; fi
  err "examples: 443   8080=80   2000-2010   443=10.0.0.5:8443"; return 1
}
v_direct_portmap() {
  # as above, plus several Kharej servers behind one port: 443=A:443|B:443
  if [[ "$1" =~ ^[][0-9A-Za-z.:=|-]+$ ]] && [[ "$1" =~ [0-9] ]]; then return 0; fi
  err "examples: 443   8080=80   2000-2010   443=10.200.0.2:443|10.200.1.2:443"; return 1
}
v_paths() {
  if [[ "$1" =~ ^[0-9]+$ ]] && [ "$1" -ge 1 ] && [ "$1" -le 16 ]; then return 0; fi
  err "paths must be a number from 1 to 16"; return 1
}

# ---- reading a tunnel's config and state ----
list_names() { ls "$CFGDIR"/*.toml 2>/dev/null | sed 's#.*/##; s#\.toml$##' || true; }

# cfg_get <file> <key> — the value of a top-level key, unquoted, without comments
cfg_get() {
  local line
  line="$(grep -m1 -E "^$2[[:space:]]*=" "$1" 2>/dev/null || true)"
  if [ -z "$line" ]; then return 0; fi
  line="${line#*=}"; line="${line#"${line%%[![:space:]]*}"}"
  case "$line" in
    \"*) line="${line#\"}"; printf '%s' "${line%%\"*}" ;;
    \[*) printf '%s' "${line%%]*}]" ;;
    *) printf '%s' "${line%%[[:space:]#]*}" ;;
  esac
}

# In the menu "server" is the Iran side and "client" the Kharej side. In a direct
# tunnel the Iran side may be the one that connects out; "side" in its config
# (or, in one written by hand, public ports on the dialling end) says so.
tunnel_kind() {
  if grep -q '^\[server\]' "$1" 2>/dev/null; then printf 'reverse server'
  elif grep -q '^\[client\]' "$1" 2>/dev/null; then printf 'reverse client'
  elif grep -q '^\[direct\]' "$1" 2>/dev/null; then
    case "$(cfg_get "$1" side)" in
      iran) printf 'direct server' ;;
      kharej) printf 'direct client' ;;
      *) if [ -n "$(list_ports "$1")" ]; then printf 'direct server'; else printf 'direct %s' "$(cfg_get "$1" role)"; fi ;;
    esac
  else printf 'unknown'; fi
}

# the tunnel's own status panel (127.0.0.1:web_port/stats), when it has one
tunnel_stats() {
  local wp; wp="$(cfg_get "$CFGDIR/$1.toml" web_port)"
  if [ -z "$wp" ] || [ "$wp" = 0 ]; then return 0; fi
  curl -s --max-time 1 "http://127.0.0.1:$wp/stats" 2>/dev/null || true
}
json_num() { printf '%s' "$1" | grep -oE "\"$2\":[0-9]+" | head -1 | sed 's/.*://' || true; }
json_list() { printf '%s' "$1" | grep -oE "\"$2\":\[[^]]*\]" | head -1 | sed 's/^[^[]*//' | tr -d '[]"' | sed 's/,/  /g' || true; }
json_str() { printf '%s' "$1" | grep -oE "\"$2\":\"[^\"]*\"" | head -1 | sed 's/^[^:]*:"//; s/"$//' || true; }
json_bool() { printf '%s' "$1" | grep -oE "\"$2\":(true|false)" | head -1 | sed 's/.*://' || true; }

on_off() { if [ "$1" = true ]; then printf on; else printf off; fi; }
human_bytes() {
  awk -v n="${1:-0}" 'BEGIN { split("B KiB MiB GiB TiB", u, " "); i = 1; while (n >= 1024 && i < 5) { n /= 1024; i++ }
    if (i == 1) printf "%d %s", n, u[i]; else printf "%.1f %s", n, u[i] }'
}
fmt_dur() {
  local s=${1:-0}
  if [ "$s" -ge 86400 ]; then printf '%dd %dh' $((s / 86400)) $((s % 86400 / 3600))
  elif [ "$s" -ge 3600 ]; then printf '%dh %dm' $((s / 3600)) $((s % 3600 / 60))
  elif [ "$s" -ge 60 ]; then printf '%dm %ds' $((s / 60)) $((s % 60))
  else printf '%ds' "$s"; fi
}

# tunnel_state <name> — sets ST_COLOR / ST_TEXT (and ST_JSON for the caller):
# not only "the service runs" but whether the other server is actually connected.
tunnel_state() {
  local n=$1 f="$CFGDIR/$1.toml" act
  ST_JSON=""
  act="$(systemctl is-active "pol-$n.service" 2>/dev/null || true)"
  if [ "$act" != active ]; then
    ST_COLOR=$C_RED; ST_TEXT="○ ${act:-stopped}"
    return 0
  fi
  ST_COLOR=$C_GRN; ST_TEXT="● running"
  ST_JSON="$(tunnel_stats "$n")"
  if [ -z "$ST_JSON" ]; then return 0; fi
  case "$(tunnel_kind "$f")" in
    "reverse server")
      if [ "$(json_bool "$ST_JSON" client_connected)" = true ]; then
        ST_TEXT="● running · Kharej connected"
      else
        ST_COLOR=$C_YEL; ST_TEXT="● running · waiting for Kharej"
      fi
      if [ -n "$(json_list "$ST_JSON" ports_down)" ]; then ST_COLOR=$C_YEL; ST_TEXT="$ST_TEXT · a port is not open"; fi ;;
    "reverse client")
      case "$(json_bool "$ST_JSON" server_connected)" in
        true) ST_TEXT="● running · connected to Iran" ;;
        false) ST_COLOR=$C_YEL; ST_TEXT="● running · cannot reach Iran" ;;
      esac ;;
    direct*)
      if [ "$(json_bool "$ST_JSON" peer_connected)" = true ]; then
        ST_TEXT="● running · $(if [ "$(tunnel_kind "$f")" = "direct server" ]; then printf 'Kharej connected'; else printf 'connected to Iran'; fi)"
      else
        ST_COLOR=$C_YEL; ST_TEXT="● running · $(if [ "$(tunnel_kind "$f")" = "direct server" ]; then printf 'waiting for Kharej'; else printf 'cannot reach Iran'; fi)"
      fi
      if [ -n "$(json_list "$ST_JSON" ports_down)" ]; then ST_COLOR=$C_YEL; ST_TEXT="$ST_TEXT · a port is not open"; fi ;;
  esac
  return 0
}

public_ip() { ip route get 1.1.1.1 2>/dev/null | awk '{for (i = 1; i < NF; i++) if ($i == "src") { print $(i + 1); exit }}' || true; }
public_ip6() { ip -6 route get 2606:4700:4700::1111 2>/dev/null | awk '{for (i = 1; i < NF; i++) if ($i == "src" && $(i + 1) !~ /^f[cde]/) { print $(i + 1); exit }}' || true; }
is_private_ip() { [[ "$1" =~ ^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|127\.|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.) ]]; }

# ---- "is there a newer release?" without ever blocking the menu ----
LATEST_CACHE="/run/pol-latest-tag"
refresh_latest() {
  if find "$LATEST_CACHE" -mmin -360 2>/dev/null | grep -q .; then return 0; fi
  (
    t="$(latest_tag || true)"
    if [ -n "$t" ]; then printf '%s' "$t" > "$LATEST_CACHE.tmp" && mv -f "$LATEST_CACHE.tmp" "$LATEST_CACHE"; fi
  ) >/dev/null 2>&1 &
}
update_note() {
  local tag cur
  tag="$(cat "$LATEST_CACHE" 2>/dev/null || true)"
  cur="$([ -x "$BIN" ] && "$BIN" -version 2>/dev/null | awk '{print $2}' || true)"
  if [ -n "$tag" ] && [ -n "$cur" ] && [ "v$cur" != "$tag" ]; then
    printf '%s%s is available%s — choose %s4%s (Install / update)' "$C_YEL" "$tag" "$C_RESET" "$C_B" "$C_RESET"
  fi
}

# ---- join code: everything the other server needs, in one line to paste ----
# pol://j.<base64url of "v=1;k=r;a=HOST:PORT;tr=...;tk=TOKEN;...">. It holds the
# token, so it is as secret as the token.
JOIN_PREFIX="pol://j."
code_encode() { printf '%s' "$1" | base64 -w0 | tr '+/' '-_' | tr -d '='; }
code_decode() {
  local s; s="$(printf '%s' "$1" | tr '_-' '/+')"
  case $((${#s} % 4)) in 2) s="$s==" ;; 3) s="$s=" ;; esac
  printf '%s' "$s" | base64 -d 2>/dev/null || true
}
code_field() { printf '%s' "$1" | tr ';' '\n' | sed -n "s/^$2=//p" | head -1; }

# carrier_family <direct carrier> — the IP version its packets need: 4, 6 or any
carrier_family() { case "$1" in udp | fou | gue | "") printf any ;; gre6) printf 6 ;; *) printf 4 ;; esac; }
tunnel_family() {
  if grep -q '^\[direct\]' "$1"; then carrier_family "$(cfg_get "$1" carrier)"
  elif [ -n "$(cfg_get "$1" spoof_source)" ]; then printf 4
  else printf any; fi
}
# host_fits <host> <4|6|any> — a name always does, it can have both
host_fits() {
  case "$2" in
    6) if [[ "$1" =~ ^[0-9.]+$ ]]; then err "this needs an IPv6 address"; return 1; fi ;;
    4) if [[ "$1" == *:* ]]; then err "this needs an IPv4 address"; return 1; fi ;;
  esac
}
bracket() { if [[ "$1" == *:* && "$1" != \[* ]]; then printf '[%s]' "$1"; else printf '%s' "$1"; fi; }

# ask_family <var> — which IP version the two servers use between them; asked
# first, since it decides what else can be chosen
ask_family() {
  local __a6; __a6="$(public_ip6)"
  step "IPv4 or IPv6" "— only between the two servers; users connect over IPv4 either way"
  if [ -z "$__a6" ]; then
    hint "this server has no IPv6, so the tunnel uses IPv4"
    printf -v "$1" 4
    return 0
  fi
  choose "$1" 1 \
    "4|IPv4|the usual one" \
    "6|IPv6|when IPv4 between the servers is cut or unstable" || return 1
  if [ "${!1}" = 6 ]; then
    warn "the other server needs IPv6 too — this must show an address there:  ip -6 route get 2606:4700:4700::1111"
  fi
}

# ask_own_address <var> <4|6|any> — how the other server reaches this one
ask_own_address() {
  local __v=$1 __fam=$2 __a4="" __a6="" __how=other __def="" __h
  if [ "$__fam" != 6 ]; then __a4="$(public_ip)"; fi
  if [ "$__fam" != 4 ]; then __a6="$(public_ip6)"; fi
  if [ -n "$__a4" ] && is_private_ip "$__a4"; then
    warn "$__a4 looks like a private address — the other server needs the public IP or domain"
    __a4=""
  fi
  if [ -n "$__a4" ] && [ -n "$__a6" ]; then
    step "IPv4 or IPv6" "— between the two servers; users can come over IPv4 either way"
    choose __how 1 \
      "4|IPv4|$__a4 — the usual one" \
      "6|IPv6|$__a6 — when IPv4 between the servers is cut or unstable" \
      "other|Another|type an address or a domain" || return 1
  fi
  case "$__how" in
    4) __h=$__a4 ;;
    6) __h=$__a6 ;;
    *)
      if [ -z "$__a4" ] || [ -z "$__a6" ]; then __def="$__a4$__a6"; fi
      while true; do
        ask __h "this server's public IP or domain" "$__def" v_host || return 1
        if host_fits "$__h" "$__fam"; then break; fi
      done ;;
  esac
  printf -v "$__v" '%s' "$__h"
}

# join_code <tunnel name> <public host> — prints the code for a server tunnel
join_code() {
  local f="$CFGDIR/$1.toml" host=$2 kind port body
  host="$(bracket "$host")"
  kind="$(tunnel_kind "$f")"
  port="$(cfg_get "$f" bind_addr)"; port="${port##*:}"
  case "$kind" in
    "reverse server")
      body="v=1;k=r;a=$host:$port;tr=$(cfg_get "$f" transport);tk=$(cfg_get "$f" token)"
      body+=";e=$(cfg_get "$f" encryption);pf=$(cfg_get "$f" performance)" ;;
    "direct server")
      body="v=1;k=d;a=$host:$port;tk=$(cfg_get "$f" token)"
      # this side connects out: the other one only needs the port to listen on
      if [ "$(cfg_get "$f" role)" = client ]; then port="$(cfg_get "$f" remote_addr)"; body="v=1;k=x;a=${port##*:};tk=$(cfg_get "$f" token)"; fi
      # the two tunnel addresses swap places on the other side
      body+=";l=$(cfg_get "$f" peer_ip);p=$(cfg_get "$f" local_ip);c=$(cfg_get "$f" carrier)"
      body+=";n=$(cfg_get "$f" paths);m=$(cfg_get "$f" auto_mtu);s=$(cfg_get "$f" sni_domain)" ;;
    *) return 1 ;;
  esac
  printf '%s%s' "$JOIN_PREFIX" "$(code_encode "$body")"
}

# show_join <name> [4|6] — ask for this server's public address, print the code and
# what to do with it
show_join() {
  local n=$1 host="" out=""
  if [ "$(cfg_get "$CFGDIR/$n.toml" role)" = client ]; then out=1; fi
  section "Join code for '$n'"
  hint "The Kharej server needs the port, the token and the settings of this tunnel."
  hint "The code below carries all of it — paste it there, type nothing."
  if [ -z "$out" ]; then ask_own_address host "${2:-$(tunnel_family "$CFGDIR/$n.toml")}" || return 1; fi
  printf '\n  %s%s%s\n\n' "$C_CYN" "$(join_code "$n" "$host")" "$C_RESET"
  local type=Reverse
  case "$(tunnel_kind "$CFGDIR/$n.toml")" in direct*) type=Direct ;; esac
  say "  On the Kharej server:"
  say "    1. run the same installer (or ${C_B}poltunnel${C_RESET})"
  say "    2. choose ${C_B}1${C_RESET} (New tunnel), then ${C_B}$type${C_RESET} -> ${C_B}Kharej${C_RESET} -> ${C_B}Join code${C_RESET}"
  say "    3. paste the code"
  hint "Keep the code private: it contains the tunnel's token."
}

# ---- creating tunnels ----
T_TRANSPORTS=(
  "tcpmux|tcpmux|TCP, many connections over a few — the usual choice"
  "tcp|tcp|plain TCP, one connection per user"
  "wsmux|wsmux|WebSocket + mux — works through a CDN"
  "wssmux|wssmux|WebSocket over TLS + mux — looks like HTTPS"
  "ws|ws|WebSocket, one connection per user"
  "wss|wss|WebSocket over TLS, one connection per user"
  "spoofmux|spoofmux|UDP with its own reliability + mux — for lossy routes"
  "spoof|spoof|UDP with its own reliability, one connection per user"
)
T_PROFILES=(
  "balance|balance|light on CPU and RAM — small or shared server"
  "turbo|turbo|larger windows, quicker recovery — recommended"
  "aggressive|aggressive|pushes hardest, also through loss — more RAM and CPU"
  "throughput|throughput|bulk transfer (downloads/uploads) — not for games"
)

step() { printf '\n%s%s%s %s\n' "$C_B" "$1" "$C_RESET" "${2:-}"; }

# finish_create <name> — start the service; on failure leave nothing behind
finish_create() {
  local name=$1 f="$CFGDIR/$1.toml"
  chmod 600 "$f"
  if ! write_service "$name"; then
    remove_tunnel "$name"
    err "tunnel '$name' was not created (nothing was left behind) — fix the cause above and create it again"
    return 1
  fi
  ok "tunnel '$name' is running"
}

# confirm_create — the summary is on screen; last chance to back out
confirm_create() {
  if ask_yn "$(printf '\n  create this tunnel? [%sY%s/n]:' "$C_CYN" "$C_RESET")" y; then return 0; fi
  warn "cancelled — nothing was created"
  return 1
}

create_reverse_server() {
  local name tr bind enc perf udp token line f ports=() first p fam
  step "Reverse tunnel, Iran server" "— users connect here; the Kharej server connects to this one"
  ask name "tunnel name" "$(default_name main)" v_new_name || return 1
  ask_family fam || return 1
  step "Transport" "— how the two servers talk; must be the same on both"
  choose tr 1 "${T_TRANSPORTS[@]}" || return 1
  ask bind "tunnel port (the Kharej server connects to it)" 3080 v_free_port || return 1
  step "Public ports" "— what users connect to on this server"
  hint "443          this server :443  ->  Kharej 127.0.0.1:443"
  hint "8080=80      this server :8080 ->  Kharej 127.0.0.1:80"
  hint "2000-2010    a range          |  443=10.0.0.5:8443  to another host"
  while true; do
    if [ ${#ports[@]} -eq 0 ]; then
      ask line "port" "" v_portmap || return 1
    else
      read -rp "  another port (Enter to finish): " line || line=""
      if [ -z "$line" ]; then break; fi
      v_portmap "$line" || continue
    fi
    ports+=("$line")
  done
  if ask_yn "$(printf '\n  forward UDP on these ports too (games, calls, QUIC)? [y/%sN%s]:' "$C_CYN" "$C_RESET")" n; then udp=true; else udp=false; fi
  step "Performance" "— use the same profile on both servers"
  choose perf 2 "${T_PROFILES[@]}" || return 1
  if ask_yn "$(printf '\n  encrypt the tunnel (AES-256-GCM)? [%sY%s/n]:' "$C_CYN" "$C_RESET")" y; then enc=true; else enc=false; fi

  section "Summary"
  kv name "$name"; kv kind "reverse tunnel, Iran server"; kv between "IPv$fam"; kv transport "$tr"; kv port "$bind  (the Kharej server connects to it)"
  kv "public" "${ports[*]}  ($(if [ "$udp" = true ]; then printf 'TCP and UDP'; else printf 'TCP only'; fi))"; kv profile "$perf"; kv encryption "$enc"
  confirm_create || return 1

  token="$(gen_token)" || return 1
  f="$CFGDIR/$name.toml"
  {
    echo "[server]"
    echo "bind_addr = \"0.0.0.0:$bind\""
    echo "transport = \"$tr\""
    echo "token = \"$token\""
    echo "encryption = $enc"
    echo "accept_udp = $udp"
    echo "performance = \"$perf\""
    echo "heartbeat = 20"
    echo "web_port = $(next_web_port)"
    echo "log_level = \"info\""
    printf 'ports = ['
    first=1
    for p in "${ports[@]}"; do
      if [ $first -eq 1 ]; then first=0; else printf ', '; fi
      printf '"%s"' "$p"
    done
    echo "]"
  } > "$f"
  finish_create "$name" || return 1
  show_join "$name" "$fam" || true
}

# write_client <name> <remote> <transport> <token> <enc> <perf> <proxy> [pool] [backups...]
write_client() {
  local name=$1 remote=$2 tr=$3 token=$4 enc=$5 perf=$6 proxy=$7 pool=${8:-}
  shift 7; if [ $# -gt 0 ]; then shift; fi
  local f="$CFGDIR/$name.toml" first=1 b
  {
    echo "[client]"
    echo "remote_addr = \"$remote\""
    if [ $# -gt 0 ]; then
      printf 'remote_addrs = ['
      for b in "$@"; do
        if [ $first -eq 1 ]; then first=0; else printf ', '; fi
        printf '"%s"' "$b"
      done
      echo "]"
    fi
    echo "transport = \"$tr\""
    echo "token = \"$token\""
    echo "encryption = $enc"
    echo "performance = \"$perf\""
    echo "proxy_protocol = $proxy"
    if [ -n "$pool" ]; then echo "connection_pool = $pool"; fi
    echo "heartbeat = 20"
    echo "web_port = $(next_web_port)"
    echo "log_level = \"info\""
  } > "$f"
}

create_reverse_client() {
  local name tr remote token enc perf proxy pool line backups=()
  step "Reverse tunnel, Kharej server" "— connects out to the Iran server"
  ask name "tunnel name" "$(default_name main)" v_new_name || return 1
  ask remote "Iran server address (IP:PORT)" "" v_hostport || return 1
  ask token "token (shown on the Iran server)" "" v_token || return 1
  step "Transport" "— must be the same as on the server"
  choose tr 1 "${T_TRANSPORTS[@]}" || return 1
  step "Performance" "— use the same profile as the server"
  choose perf 2 "${T_PROFILES[@]}" || return 1
  if ask_yn "$(printf '\n  encrypt the tunnel (must match the server)? [%sY%s/n]:' "$C_CYN" "$C_RESET")" y; then enc=true; else enc=false; fi
  if ask_yn "$(printf '  send the real visitor IP to the backend (PROXY protocol v2)? [y/%sN%s]:' "$C_CYN" "$C_RESET")" n; then proxy=true; else proxy=false; fi
  while true; do
    read -rp "  backup server address (Enter for none): " line || line=""
    if [ -z "$line" ]; then break; fi
    v_hostport "$line" || continue
    backups+=("$line")
  done

  section "Summary"
  kv name "$name"; kv kind "reverse tunnel, Kharej server"; kv server "$remote"; kv transport "$tr"
  kv profile "$perf"; kv encryption "$enc"; kv "PROXY v2" "$proxy"
  if [ ${#backups[@]} -gt 0 ]; then kv backups "${backups[*]}"; fi
  confirm_create || return 1
  write_client "$name" "$remote" "$tr" "$token" "$enc" "$perf" "$proxy" "" ${backups[@]+"${backups[@]}"}
  finish_create "$name"
}

# write_direct <name> <role> <addr> <token> <local> <peer> <carrier> <paths> <auto_mtu> [sni] [spoof_src] [spoof_peer]
# ---- direct tunnels: free addresses, public ports ----
direct_tunnels() {
  local n
  for n in $(list_names); do
    if [ "$(tunnel_kind "$CFGDIR/$n.toml")" = "direct ${1:-server}" ]; then printf '%s\n' "$n"; fi
  done
}

# the first 10.200.N.x that no tunnel and no interface of this server uses:
# every Kharej server needs a pair of addresses of its own. One that another
# tunnel's ports still name counts as used: a new server given that address
# would receive those users.
next_tunnel_net() {
  local i=0
  while [ $i -lt 254 ]; do
    if ! grep -qsE "^[[:space:]]*(local_ip|peer_ip)[[:space:]]*=[[:space:]]*\"10\\.200\\.$i\\.|[=|][[:space:]]*10\\.200\\.$i\\.[0-9]+:" "$CFGDIR"/*.toml 2>/dev/null &&
      ! ip -4 -o addr show 2>/dev/null | grep -F " 10.200.$i." >/dev/null; then break; fi
    i=$((i + 1))
  done
  printf '10.200.%d' "$i"
}

# next_direct_port <paths> — the first port from 3090 up whose whole range is
# not used by another direct tunnel
next_direct_port() {
  local want=$1 p=3090 n b c again=1
  while [ $again -eq 1 ]; do
    again=0
    for n in $(list_names); do
      if ! grep -q '^\[direct\]' "$CFGDIR/$n.toml"; then continue; fi
      b="$(cfg_get "$CFGDIR/$n.toml" bind_addr)"; b="${b##*:}"
      if [ -z "$b" ]; then continue; fi # it connects out and needs no port here
      c="$(cfg_get "$CFGDIR/$n.toml" paths)"; c="${c:-1}"
      if [ "$p" -lt $((b + c)) ] && [ "$b" -lt $((p + want)) ]; then p=$((b + c)); again=1; fi
    done
  done
  printf '%s' "$p"
}

# the entries of a tunnel's ports line, one per line
list_ports() { cfg_get "$1" ports | tr -d '[]" ' | tr ',' '\n' | grep . || true; }

toml_ports() {
  local p first=1
  printf 'ports = ['
  for p in "$@"; do
    if [ $first -eq 1 ]; then first=0; else printf ', '; fi
    printf '"%s"' "$p"
  done
  echo "]"
}

# port_owner <port> — the tunnel of this server that already forwards it, and its entry
port_owner() {
  local n e l lo hi
  for n in $(list_names); do
    while read -r e; do
      l="${e%%=*}"; if [[ "$l" != *-* ]]; then l="${l##*:}"; fi
      lo="${l%%-*}"; hi="${l##*-}"; hi="${hi%%:*}"
      if [[ "$lo" =~ ^[0-9]+$ && "$hi" =~ ^[0-9]+$ ]] && [ "$1" -ge "$lo" ] && [ "$1" -le "$hi" ]; then
        printf '%s %s' "$n" "$e"; return 0
      fi
    done < <(list_ports "$CFGDIR/$n.toml")
  done
}

# share_entry <entry> <its peer ip> <new peer ip> <target port on the new one>
# — the same public port with one more Kharej server behind it
share_entry() {
  local lhs="${1%%=*}" rhs out="" t old
  if [[ "$1" == *=* ]]; then rhs="${1#*=}"; else rhs="${lhs##*:}"; fi
  IFS='|' read -ra old <<<"$rhs"
  for t in "${old[@]}"; do
    if [[ "$t" =~ ^[0-9]+$ ]]; then t="$2:$t"; fi
    out+="${out:+|}$t"
  done
  printf '%s=%s|%s:%s' "$lhs" "$out" "$3" "$4"
}

# ask_direct_ports <this peer's ip> <tunnel being changed, or ""> — adds to
# D_PORTS and sets D_PROTO and D_SHARE ("tunnel old-entry new-entry")
ask_direct_ports() {
  local pip=$1 self=$2 line own on oe tp def=1
  D_SHARE=()
  step "Public ports" "— what users connect to on this server (Enter = none, only the private link)"
  hint "443          this server :443  ->  Kharej $pip:443"
  hint "8080=80      this server :8080 ->  Kharej $pip:80"
  hint "2000-2010    a range"
  warn "on the Kharej server the service must listen on 0.0.0.0 or $pip — not only on 127.0.0.1"
  while true; do
    if [ $((${#D_PORTS[@]} + ${#D_SHARE[@]})) -eq 0 ]; then
      read -rp "  port (Enter = none): " line || line=""
    else
      read -rp "  another port (Enter to finish): " line || line=""
    fi
    line="${line//[[:space:]]/}"
    if [ -z "$line" ]; then break; fi
    v_direct_portmap "$line" || continue
    if [[ "$line" =~ ^([0-9]+)(=([0-9]+))?$ ]]; then
      own="$(port_owner "${BASH_REMATCH[1]}")"; on="${own%% *}"; oe="${own#* }"; tp="${BASH_REMATCH[3]:-${BASH_REMATCH[1]}}"
      if [ -n "$own" ] && [ "$on" != "$self" ]; then
        if [ "$(tunnel_kind "$CFGDIR/$on.toml")" != "direct server" ] || [[ "${oe%%=*}" == *-* ]]; then
          err "port ${BASH_REMATCH[1]} is already used by the tunnel '$on' — pick another"; continue
        fi
        if [[ "|${oe#*=}|" == *"|$pip:"* ]]; then ok "port ${BASH_REMATCH[1]} is shared with '$on' already"; continue; fi
        if ask_yn "$(printf "  port %s already goes to the Kharej server of '%s'. Share it, so users are split between both? ('%s' restarts once) [%sY%s/n]:" "${BASH_REMATCH[1]}" "$on" "$on" "$C_CYN" "$C_RESET")" y; then
          D_SHARE+=("$on $oe $(share_entry "$oe" "$(cfg_get "$CFGDIR/$on.toml" peer_ip)" "$pip" "$tp")")
          ok "users of port ${BASH_REMATCH[1]} will be split between '$on' and this one"
        fi
        continue
      fi
    fi
    D_PORTS+=("$line")
  done
  if [ ${#D_PORTS[@]} -gt 0 ]; then
    step "What to forward on these ports"
    case "$D_PROTO" in both) def=2 ;; udp) def=3 ;; esac
    choose D_PROTO "$def" \
      "tcp|TCP|websites, most V2Ray/Xray setups" \
      "both|TCP and UDP|also games, calls, QUIC" \
      "udp|UDP only|WireGuard, Hysteria" || return 1
  fi
}

proto_label() { case "$1" in both) printf 'TCP and UDP' ;; udp) printf 'UDP only' ;; *) printf 'TCP only' ;; esac; }

# set_key <file> <key> <whole new line, or "" to remove it>
set_key() {
  local tmp; tmp="$(mktemp "${1%/*}/.edit.XXXXXX")"
  K="$2" L="$3" awk 'BEGIN { k = ENVIRON["K"]; l = ENVIRON["L"] }
    $0 ~ "^" k "[ \t]*=" { if (!done && l != "") print l; done = 1; next }
    { print }
    END { if (!done && l != "") print l }' "$1" > "$tmp"
  chmod 600 "$tmp"; mv -f "$tmp" "$1"
}

# apply_shares — puts the new Kharej server behind the shared ports
apply_shares() {
  local s on old new f e list=()
  for s in ${D_SHARE[@]+"${D_SHARE[@]}"}; do
    read -r on old new <<<"$s"
    f="$CFGDIR/$on.toml"; list=()
    while read -r e; do
      if [ "$e" = "$old" ]; then e="$new"; fi
      list+=("$e")
    done < <(list_ports "$f")
    set_key "$f" ports "$(toml_ports "${list[@]}")"
    if systemctl restart "pol-$on.service"; then ok "port ${old%%=*} of '$on' is shared now ('$on' was restarted)"; else err "restarting '$on' failed"; fi
  done
}

# set_direct_ports <tunnel> — the public ports of an existing direct tunnel
set_direct_ports() {
  local n=$1 f="$CFGDIR/$1.toml" cur bak out e how=new
  cur="$(list_ports "$f" | tr '\n' ' ')"
  D_PORTS=(); D_PROTO="$(cfg_get "$f" port_protocol)"
  if [ -z "$D_PROTO" ] && [ "$(cfg_get "$f" accept_udp)" = true ]; then D_PROTO=both; fi
  D_PROTO=${D_PROTO:-tcp}
  section "Public ports of '$n'"
  if [ -n "$cur" ]; then
    kv now "$cur ($(proto_label "$D_PROTO"))"
    choose how 1 \
      "add|Add|keep these and add more" \
      "new|Replace|enter a new list" || return 1
    if [ "$how" = add ]; then while read -r e; do D_PORTS+=("$e"); done < <(list_ports "$f"); fi
  fi
  ask_direct_ports "$(cfg_get "$f" peer_ip)" "$n" || return 1
  if ! ask_yn "$(printf '\n  use these ports: %s? [%sY%s/n]:' "${D_PORTS[*]:-none}" "$C_CYN" "$C_RESET")" y; then warn "nothing was changed"; return 0; fi
  bak="$(mktemp "$CFGDIR/.$n.XXXXXX")"; cp "$f" "$bak"
  if [ ${#D_PORTS[@]} -gt 0 ]; then
    set_key "$f" ports "$(toml_ports "${D_PORTS[@]}")"; set_key "$f" port_protocol "port_protocol = \"$D_PROTO\""
  else
    set_key "$f" ports ""; set_key "$f" port_protocol ""
  fi
  set_key "$f" accept_udp ""
  # without ports nothing else would tell that this dialling end is the Iran side
  if [ "$(cfg_get "$f" role)" = client ]; then set_key "$f" side 'side = "iran"'; fi
  if [ -z "$(cfg_get "$f" web_port)" ]; then set_key "$f" web_port "web_port = $(next_web_port)"; fi
  if ! out="$("$BIN" -check -c "$f" 2>&1)"; then
    mv -f "$bak" "$f"; err "not changed: ${out#config: }"; return 1
  fi
  rm -f "$bak"
  systemctl restart "pol-$n.service"
  apply_shares
  ok "'$n' was restarted with the new ports"
}

# shared_with <peer ip> [tunnel to leave out] — the tunnels whose public ports send users there
shared_with() {
  local n
  if [ -z "$1" ]; then return 0; fi
  for n in $(direct_tunnels server); do
    if [ "$n" != "${2:-}" ] && list_ports "$CFGDIR/$n.toml" | grep -E "[=|]${1//./\\.}:" >/dev/null; then printf '%s\n' "$n"; fi
  done
}

# unshare_peer <peer ip of a deleted tunnel> — takes it out of the ports other tunnels share with it
unshare_peer() {
  local n f e t rhs old list
  for n in $(shared_with "$1"); do
    f="$CFGDIR/$n.toml"; list=()
    while read -r e; do
      if [[ "$e" == *=* ]]; then
        rhs=""; IFS='|' read -ra old <<<"${e#*=}"
        for t in "${old[@]}"; do if [ "${t%:*}" != "$1" ]; then rhs+="${rhs:+|}$t"; fi; done
        if [ -z "$rhs" ]; then continue; fi
        e="${e%%=*}=$rhs"
      fi
      list+=("$e")
    done < <(list_ports "$f")
    if [ ${#list[@]} -gt 0 ]; then set_key "$f" ports "$(toml_ports "${list[@]}")"; else set_key "$f" ports ""; fi
    if systemctl restart "pol-$n.service"; then ok "'$n' no longer sends users to it ('$n' was restarted)"; else err "restarting '$n' failed"; fi
  done
}

v_tunnel_ip() {
  local n
  v_ipv4 "$1" || return 1
  n="$(shared_with "$1")"; n="${n%%$'\n'*}"
  if [ -n "$n" ]; then err "the public ports of tunnel '$n' still send users to $1 — take another address, or change them first"; return 1; fi
}

# set_fec <tunnel> — lost-packet recovery on or off; the other server follows
set_fec() {
  local n=$1 f="$CFGDIR/$1.toml" how
  section "Lost-packet recovery of '$n'"
  hint "for games and calls on a route that loses packets; downloads get slower, since extra packets are sent all the time"
  choose how 1 \
    "0 0|Off|no extra traffic — right for a clean route and for plain downloads" \
    "10 3|Normal|3 extra for every 10 packets (30% more traffic)" \
    "10 5|Strong|5 extra for every 10 packets (50% more traffic), for more than 5% loss" || return 1
  if [ "$how" = "0 0" ]; then
    set_key "$f" fec_data ""; set_key "$f" fec_parity ""
  else
    set_key "$f" fec_data "fec_data = ${how% *}"; set_key "$f" fec_parity "fec_parity = ${how#* }"
  fi
  systemctl restart "pol-$n.service"
  ok "saved and restarted — set it on one server only, the other one follows (if its pol is up to date)"
}

write_direct() {
  local name=$1 role=$2 addr=$3 token=$4 lip=$5 pip=$6 car=$7 paths=$8 amtu=$9 sni=${10:-} spsrc=${11:-} sppeer=${12:-}
  {
    echo "[direct]"
    echo "role = \"$role\""
    if [ -n "${D_SIDE:-}" ]; then echo "side = \"$D_SIDE\""; fi
    if [ "$role" = server ]; then echo "bind_addr = \"0.0.0.0:$addr\""; else echo "remote_addr = \"$addr\""; fi
    echo "token = \"$token\""
    echo "tun_name = \"pol-$name\""
    echo "local_ip = \"$lip\""
    echo "peer_ip = \"$pip\""
    echo "mtu = 1400"
    echo "carrier = \"$car\""
    if [ -n "$spsrc" ]; then echo "spoof_source = \"$spsrc\""; fi
    if [ -n "$sppeer" ]; then echo "spoof_peer_ip = \"$sppeer\""; fi
    if [ -n "$sni" ]; then echo "sni_domain = \"$sni\""; fi
    echo "paths = $paths"
    echo "auto_mtu = $amtu"
    if [ ${#D_PORTS[@]} -gt 0 ]; then
      toml_ports "${D_PORTS[@]}"
      echo "port_protocol = \"$D_PROTO\""
    fi
    if [ "$D_FEC" = true ]; then echo "fec_data = 10"; echo "fec_parity = 3"; fi
    echo "web_port = $(next_web_port)"
    echo "log_level = \"info\""
  } > "$CFGDIR/$name.toml"
}

# open_hint <carrier> <first port> <paths> — what the listening server must let in
open_hint() {
  case "$1" in
    pck | sni) warn "allow inbound TCP on ports $2-$(($2 + $3 - 1)) in this server's firewall" ;;
    icmp) warn "allow inbound ICMP (echo) in this server's firewall" ;;
    gre | grekey | gretap | gre6) warn "allow inbound GRE (IP protocol 47) in this server's firewall, and at the datacenter if it has one" ;;
    ipip) warn "allow inbound IPIP (IP protocol 4) in this server's firewall, and at the datacenter if it has one" ;;
    *) warn "allow inbound UDP on ports $2-$(($2 + $3 - 1)) in this server's firewall, if it has one" ;;
  esac
}

# create_direct <server|client> — the Iran or the Kharej side
create_direct() {
  local role=$1 name lip pip car spsrc="" sppeer="" sni="" paths amtu addr token net dir listens khost fam cars=()
  D_PORTS=(); D_SHARE=(); D_PROTO=tcp; D_FEC=false; D_SIDE=""
  net="$(next_tunnel_net)"
  if [ "$role" = server ]; then
    step "Direct tunnel, Iran server" "— an encrypted L3 link"
  else
    step "Direct tunnel, Kharej server" "— an encrypted L3 link"
  fi
  step "Who connects?" "— users arrive at the Iran server either way; the same answer on both"
  choose dir 1 \
    "in|Kharej to Iran|the usual way" \
    "out|Iran to Kharej|when the Iran datacenter lets nothing in from abroad" || return 1
  if [ "$dir" = in ]; then
    if [ "$role" = server ]; then listens=yes; else listens=no; fi
  elif [ "$role" = server ]; then listens=no; D_SIDE=iran
  else listens=yes; D_SIDE=kharej; fi
  ask_family fam || return 1
  ask name "tunnel name" "$(default_name l3)" v_new_direct_name || return 1
  if [ "$role" = server ]; then
    ask lip "this side's tunnel IP" "$net.1" v_tunnel_ip || return 1
    ask pip "the other side's tunnel IP" "$net.2" v_tunnel_ip || return 1
  else
    warn "enter the two tunnel IPs exactly as the Iran server shows them (its second tunnel uses 10.200.1.x, the third 10.200.2.x) — with other ones the tunnel connects but carries nothing"
    ask lip "this side's tunnel IP" "$net.2" v_tunnel_ip || return 1
    ask pip "the other side's tunnel IP" "$net.1" v_tunnel_ip || return 1
  fi
  step "Carrier" "— how this side's packets look on the wire (all but udp need root)"
  cars=("udp|udp|plain UDP")
  if [ "$fam" = 6 ]; then
    cars+=("gre6|gre6|GRE (IP protocol 47), encrypted — some routes let it through when UDP is cut"
      "fou|fou|GRE inside UDP"
      "gue|gue|GRE inside UDP, with a GUE header")
  else
    cars+=("spoof|spoof|UDP with a forged source IP (the datacenter must allow it)"
      "pck|pck|hand-built TCP segments, no real connection"
      "sni|sni|pck, preceded by a TLS ClientHello naming an allowed domain"
      "icmp|icmp|ICMP echo — when only ping gets through"
      "gre|gre|GRE (IP protocol 47), encrypted — some routes let it through when TCP and UDP are cut"
      "grekey|grekey|GRE with a key"
      "gretap|gretap|GRE carrying Ethernet frames"
      "ipip|ipip|IP in IP (IP protocol 4)"
      "fou|fou|GRE inside UDP"
      "gue|gue|GRE inside UDP, with a GUE header")
  fi
  choose car 1 "${cars[@]}" || return 1
  if [ "$car" != udp ] && [ "$car" != spoof ]; then hint "choose the same carrier on the other server"; fi
  if [ "$car" = spoof ]; then ask spsrc "forged source IP" 10.10.10.10 v_ipv4 || return 1; fi
  if [ "$car" = sni ]; then ask sni "domain to name in the TLS ClientHello" www.cloudflare.com v_host || return 1; fi
  # nothing in these packets tells paths apart
  case "$car" in
    gre | gretap | ipip | gre6) paths=1 ;;
    *) ask paths "paths (parallel sockets, same on both sides)" 1 v_paths || return 1 ;;
  esac
  if ask_yn "$(printf '  measure the route and set the MTU automatically? [%sY%s/n]:' "$C_CYN" "$C_RESET")" y; then amtu=true; else amtu=false; fi

  if [ "$listens" = yes ]; then
    if [ "$role" = server ]; then
      ask addr "tunnel port (the Kharej server connects to it)" "$(next_direct_port "$paths")" v_port || return 1
    else
      ask addr "tunnel port (the Iran server connects to it)" "$(next_direct_port "$paths")" v_port || return 1
    fi
    if [ "$fam" = 4 ]; then
      read -rp "  the other side's REAL IP, only if it uses carrier spoof (Enter = no): " sppeer || sppeer=""
      if [ -n "$sppeer" ]; then v_ipv4 "$sppeer" || return 1; fi
    fi
  elif [ "$role" = server ]; then
    while true; do
      ask khost "the Kharej server's IPv$fam address or domain" "" v_host || return 1
      if host_fits "$khost" "$fam"; then break; fi
    done
    ask addr "tunnel port on the Kharej server" 3090 v_port || return 1
    addr="$(bracket "$khost"):$addr"
  else
    while true; do
      ask addr "Iran server address ($(if [ "$fam" = 6 ]; then printf '[IPv6]:PORT'; else printf 'IP:PORT'; fi))" "" v_hostport || return 1
      if host_fits "${addr%:*}" "$fam"; then break; fi
    done
  fi
  if [ "$role" = server ]; then
    ask_direct_ports "$pip" "" || return 1
    if ask_yn "$(printf '\n  recover lost packets? (only for games and calls on a lossy route: 30%% more traffic, slower downloads) [y/%sN%s]:' "$C_CYN" "$C_RESET")" n; then D_FEC=true; fi
  else
    ask token "token (shown on the Iran server)" "" v_token || return 1
  fi

  section "Summary"
  kv name "$name"; kv kind "direct tunnel, $(if [ "$role" = server ]; then printf Iran; else printf Kharej; fi) server"; kv "tunnel IPs" "$lip (this side)  <->  $pip"
  kv between "IPv$fam"; kv carrier "$car"; kv paths "$paths"; kv "auto MTU" "$amtu"
  if [ "$listens" = yes ]; then kv listens "port $addr  (the other server connects to it)"; else kv "connects" "to $addr"; fi
  if [ "$role" = server ]; then
    if [ ${#D_PORTS[@]} -gt 0 ]; then kv public "${D_PORTS[*]}  ($(proto_label "$D_PROTO"))"; fi
    if [ "$D_FEC" = true ]; then kv recovery "on, 3 extra for every 10 packets"; fi
  fi
  confirm_create || return 1

  if [ "$role" = server ]; then
    token="$(gen_token)" || return 1
  fi
  if [ "$listens" = yes ]; then open_hint "$car" "$addr" "$paths"; fi
  write_direct "$name" "$(if [ "$listens" = yes ]; then printf server; else printf client; fi)" "$addr" "$token" "$lip" "$pip" "$car" "$paths" "$amtu" "$sni" "$spsrc" "$sppeer"
  finish_create "$name" || return 1
  if [ "$role" = server ]; then apply_shares; show_join "$name" "$fam" || true; else hint_direct_service "$lip"; fi
}

hint_direct_service() {
  hint "services on this server must listen on 0.0.0.0 or $1 to be reached through the tunnel (127.0.0.1 is not enough)"
}

# create_from_code — the other server's join code fills in everything
create_from_code() {
  local want=${1:-} code body kind name addr token
  step "Join code" "— paste the code the Iran server showed"
  while true; do
    read -rp "  code: " code || return 1
    code="${code//[[:space:]]/}"
    if [ -z "$code" ]; then warn "cancelled"; return 1; fi
    body=""
    if [ "${code#"$JOIN_PREFIX"}" != "$code" ]; then body="$(code_decode "${code#"$JOIN_PREFIX"}")"; fi
    if [ "$(code_field "$body" v)" = 1 ] && [ -n "$(code_field "$body" a)" ] && [ -n "$(code_field "$body" tk)" ]; then break; fi
    err "that is not a complete join code — it starts with $JOIN_PREFIX; copy all of it (Enter to cancel)"
  done
  if ! v_token "$(code_field "$body" tk)"; then return 1; fi
  kind="$(code_field "$body" k)"; addr="$(code_field "$body" a)"; token="$(code_field "$body" tk)"
  # the code decides the type; say so when it is not the one picked on the way here
  if [ "$want" = reverse ] && [[ "$kind" = d || "$kind" = x ]]; then warn "this code is for a direct tunnel — creating that"; fi
  if [ "$want" = direct ] && [ "$kind" = r ]; then warn "this code is for a reverse tunnel — creating that"; fi

  section "From the code"
  case "$kind" in
    r)
      local tr enc perf
      tr="$(code_field "$body" tr)"; enc="$(code_field "$body" e)"; perf="$(code_field "$body" pf)"
      if [ "$enc" != true ]; then enc=false; fi
      case "$perf" in balance | turbo | aggressive | throughput) ;; *) perf=balance ;; esac
      kv kind "reverse tunnel, Kharej server"; kv server "$addr"; kv transport "$tr"; kv profile "$perf"; kv encryption "$enc"
      echo
      ask name "tunnel name" "$(default_name main)" v_new_name || return 1
      confirm_create || return 1
      write_client "$name" "$addr" "$tr" "$token" "$enc" "$perf" false
      finish_create "$name" ;;
    d | x)
      local lip pip car paths amtu sni drole=client
      D_SIDE=""
      if [ "$kind" = x ]; then
        drole=server; D_SIDE=kharej
        if ! v_port "$addr"; then return 1; fi
      fi
      lip="$(code_field "$body" l)"; pip="$(code_field "$body" p)"; car="$(code_field "$body" c)"
      paths="$(code_field "$body" n)"; amtu="$(code_field "$body" m)"; sni="$(code_field "$body" s)"
      if [ "$amtu" != false ]; then amtu=true; fi
      kv kind "direct tunnel, Kharej server"
      if [ "$kind" = x ]; then kv listens "port $addr  (the Iran server connects to it)"; else kv server "$addr"; fi
      kv "tunnel IPs" "$lip (this side)  <->  $pip"
      kv carrier "${car:-udp}"; kv paths "${paths:-1}"
      if [ "$car" = spoof ]; then
        warn "carrier spoof needs a forged source set by hand — using udp on this side"
        car=udp
      fi
      echo
      ask name "tunnel name" "$(default_name l3)" v_new_direct_name || return 1
      confirm_create || return 1
      D_PORTS=(); D_PROTO=tcp; D_FEC=false
      if [ "$kind" = x ]; then
        if ss -tulnH 2>/dev/null | awk '{print $5}' | grep -E "[:.]$addr\$" >/dev/null; then
          err "port $addr is already in use on this server — create the tunnel on the Iran server again with another port"; return 1
        fi
        open_hint "${car:-udp}" "$addr" "${paths:-1}"
      fi
      write_direct "$name" "$drole" "$addr" "$token" "$lip" "$pip" "${car:-udp}" "${paths:-1}" "$amtu" "$sni"
      finish_create "$name" || return 1
      hint_direct_service "$lip" ;;
    *) err "this code is for a kind of tunnel this version does not know — update pol (Install / update) and try again"; return 1 ;;
  esac
}

# default_name <base> — base, or base2, base3 ... when taken
default_name() {
  local base=$1 i=2 n=$1
  while [ -f "$CFGDIR/$n.toml" ]; do n="$base$i"; i=$((i + 1)); done
  printf '%s' "$n"
}

# page <title> [subtitle] — each step of the wizard gets a screen of its own
page() {
  clear 2>/dev/null || true
  banner
  printf '\n  %s%s%s' "$C_B" "$1" "$C_RESET"
  if [ -n "${2:-}" ]; then printf '   %s%s%s' "$C_DIM" "$2" "$C_RESET"; fi
  printf '\n\n'
}

# kind_label — how a tunnel is named on screen: by type and by which server it
# is on, the way people think of it (the config still says server / client)
kind_label() {
  case "$1" in
    "reverse server") printf 'reverse/Iran' ;;
    "reverse client") printf 'reverse/Kharej' ;;
    "direct server") printf 'direct/Iran' ;;
    "direct client") printf 'direct/Kharej' ;;
    *) printf '%s' "$1" ;;
  esac
}

# do_create: 1) reverse or direct   2) Iran or Kharej   3) the details.
# In both types the Iran server listens and the Kharej server connects to it,
# so the Kharej side never needs an open inbound port.
do_create() {
  ensure_installed || return 1
  local type side how=manual
  page "New tunnel" "step 1 — the type"
  choose type 1 \
    "reverse|Reverse|ports on the Iran server are forwarded to the Kharej server — the usual tunnel" \
    "direct|Direct|a private encrypted network link between the two servers, with forwarded ports if you want" || return 1

  page "New $type tunnel" "step 2 — which server is this?"
  choose side 1 \
    "iran|Iran|users arrive here — set this one up first" \
    "kharej|Kharej|the service is here — set it up second" || return 1

  if [ "$side" = kharej ]; then
    page "New $type tunnel — Kharej" "step 3 — the details"
    choose how 1 \
      "code|Join code|paste the code the Iran server showed — nothing else to type" \
      "manual|By hand|enter the address, the token and the settings yourself" || return 1
  fi

  page "New $type tunnel — $([ "$side" = iran ] && printf Iran || printf Kharej)"
  case "$type/$side/$how" in
    */kharej/code) create_from_code "$type" ;;
    reverse/iran/*) create_reverse_server ;;
    reverse/kharej/*) create_reverse_client ;;
    direct/iran/*) create_direct server ;;
    direct/kharej/*) create_direct client ;;
  esac
}

# ---- one tunnel: its screen and actions ----
set_performance() {
  local n=$1 f="$CFGDIR/$1.toml" cur perf over
  if grep -q '^\[direct\]' "$f"; then
    warn "'$n' is a direct (L3) tunnel — performance profiles apply to reverse tunnels only"
    return 0
  fi
  cur="$(cfg_get "$f" performance)"
  section "Performance profile of '$n'"
  hint "current: ${cur:-balance (not set)} — use the same profile on both servers"
  choose perf 2 "${T_PROFILES[@]}" || return 1
  if grep -q '^performance *=' "$f"; then
    sed -i "s/^performance *=.*/performance = \"$perf\"/" "$f"
  else
    sed -i "0,/^transport *=/s//performance = \"$perf\"\n&/" "$f"
    if ! grep -q '^performance *=' "$f"; then echo "performance = \"$perf\"" >> "$f"; fi
  fi
  # keys written in the config win over the profile: say so instead of surprising
  over="$(grep -oE '^(connection_pool|mux_window|mux_framesize|nodelay|channel_size)' "$f" | tr '\n' ' ' || true)"
  if [ -n "$over" ]; then warn "these keys in the config override the profile: $over(delete a line to use the profile's value)"; fi
  systemctl restart "pol-$n.service"
  ok "'$n' now uses the '$perf' profile (restarted) — set the same on the other server"
}

edit_config() {
  local n=$1 f="$CFGDIR/$1.toml" ed tmp out
  ed="${EDITOR:-}"
  if [ -z "$ed" ]; then
    if command -v nano >/dev/null 2>&1; then ed=nano; elif command -v vi >/dev/null 2>&1; then ed=vi; fi
  fi
  if [ -z "$ed" ]; then err "no editor found (install nano, or set EDITOR)"; return 1; fi
  tmp="$(mktemp "$CFGDIR/.$n.XXXXXX")"
  cp "$f" "$tmp"
  while true; do
    "$ed" "$tmp" || true
    if cmp -s "$f" "$tmp"; then rm -f "$tmp"; say "no changes"; return 0; fi
    # never put a config in place that pol would refuse to start with
    if out="$("$BIN" -check -c "$tmp" 2>&1)"; then break; fi
    err "the edited config is not valid: ${out#config: }"
    if ! ask_yn "  edit it again? [Y/n] (n = discard the changes):" y; then rm -f "$tmp"; warn "changes discarded"; return 0; fi
  done
  chmod 600 "$tmp"; mv -f "$tmp" "$f"
  ok "config saved"
  if ask_yn "  restart '$n' now to apply it? [Y/n]:" y; then
    systemctl restart "pol-$n.service"
    ok "restarted"
  else
    warn "the running tunnel keeps the old settings until it is restarted"
  fi
}

live_logs() {
  hint "live log of '$1' — Ctrl+C to go back"
  trap ':' INT
  journalctl -u "pol-$1.service" -n 30 -f -o cat || true
  trap - INT
  echo
}

confirm_delete() {
  local n=$1 a
  warn "this stops and removes the tunnel '$n' and its config"
  a="$(shared_with "$(cfg_get "$CFGDIR/$n.toml" peer_ip)" "$n" | tr '\n' ' ')"
  if [ -n "$a" ]; then hint "it shares a public port with: $a— that tunnel will be restarted without it"; fi
  read -rp "  type the tunnel's name to confirm: " a || a=""
  if [ "$a" = "$n" ]; then return 0; fi
  say "cancelled — nothing was removed"
  return 1
}

draw_tunnel() {
  local n=$1 f="$CFGDIR/$1.toml" kind tr up p
  kind="$(tunnel_kind "$f")"
  tunnel_state "$n"
  clear 2>/dev/null || true
  banner
  printf '\n  %sTUNNEL%s  %s%s%s    %s%s%s\n\n' "$C_DIM" "$C_RESET" "$C_B" "$n" "$C_RESET" "$ST_COLOR" "$ST_TEXT" "$C_RESET"
  case "$kind" in
    "reverse server")
      kv kind "reverse tunnel, Iran server — users connect to this one"
      kv transport "$(cfg_get "$f" transport)   encryption $(on_off "$(cfg_get "$f" encryption)")   profile $(p="$(cfg_get "$f" performance)"; printf '%s' "${p:-balance}")"
      kv listens "$(cfg_get "$f" bind_addr)  (the Kharej server connects here)"
      kv public "$(cfg_get "$f" ports | tr -d '[]"' | sed 's/,/  /g')  ($(if [ "$(cfg_get "$f" accept_udp)" = true ]; then printf 'TCP and UDP'; else printf 'TCP only'; fi))" ;;
    "reverse client")
      kv kind "reverse tunnel, Kharej server — connects out to the Iran server"
      kv transport "$(cfg_get "$f" transport)   encryption $(on_off "$(cfg_get "$f" encryption)")   profile $(p="$(cfg_get "$f" performance)"; printf '%s' "${p:-balance}")"
      kv server "$(cfg_get "$f" remote_addr)" ;;
    direct*)
      kv kind "direct tunnel, $(if [ "$kind" = "direct server" ]; then printf Iran; else printf Kharej; fi) server — encrypted L3 link"
      kv carrier "$(cfg_get "$f" carrier)   paths $(cfg_get "$f" paths)   auto MTU $(cfg_get "$f" auto_mtu)"
      kv "tunnel IP" "$(cfg_get "$f" local_ip)  <->  $(cfg_get "$f" peer_ip)   (interface pol-$n)"
      if [ "$(cfg_get "$f" role)" = server ]; then
        kv listens "$(cfg_get "$f" bind_addr)  (the other server connects here)"
      else
        kv "connects" "to $(cfg_get "$f" remote_addr)"
      fi
      if [ "$kind" = "direct server" ]; then
        p="$(list_ports "$f" | tr '\n' ' ')"
        if [ -n "$p" ]; then
          tr="$(cfg_get "$f" port_protocol)"
          if [ -z "$tr" ] && [ "$(cfg_get "$f" accept_udp)" = true ]; then tr=both; fi
          kv public "$p ($(proto_label "$tr"))"
        else
          kv public "none — choose Public ports below to add some"
        fi
      fi
      if [ -n "$(json_str "$ST_JSON" fec)" ]; then
        kv recovery "on ($(json_str "$ST_JSON" fec))   lost packets rebuilt: $(json_num "$ST_JSON" rebuilt_packets)"
      fi ;;
  esac
  if [ -n "$ST_JSON" ]; then
    if [ -n "$(json_list "$ST_JSON" ports_down)" ]; then
      kv "not open" "${C_YEL}$(json_list "$ST_JSON" ports_down)  — probably used by another program; tried again every 5 s${C_RESET}"
    fi
    if [ "$(json_bool "$ST_JSON" encryption_differs)" = true ]; then
      kv encryption "${C_YEL}NOT encrypted: only one of the two servers has encryption = true${C_RESET}"
    fi
    up="$(json_num "$ST_JSON" uptime_sec)"
    kv uptime "$(fmt_dur "${up:-0}")"
    if [ -n "$(json_num "$ST_JSON" bytes_in)" ]; then
      kv traffic "in $(human_bytes "$(json_num "$ST_JSON" bytes_in)")   out $(human_bytes "$(json_num "$ST_JSON" bytes_out)")   open connections $(json_num "$ST_JSON" active)"
    fi
  fi
  if stale_tunnels | grep -qx "$n"; then
    kv note "${C_YEL}still running the previous pol version — choose Restart below${C_RESET}"
  fi
  kv config "$f"
  section "Recent log"
  journalctl -u "pol-$n.service" --no-pager -n 6 -o cat 2>/dev/null | cut -c1-"$(($(ui_width) - 4))" | sed 's/^/    /' || true
  echo
  hr
  # the actions, one per line, picked by number (only the ones this tunnel has)
  local items=() toggle="stop|Stop|stop the tunnel (it stays configured)"
  if [ "$(systemctl is-active "pol-$n.service" 2>/dev/null || true)" != active ]; then toggle="start|Start|start the tunnel"; fi
  items+=("restart|Restart|stop and start again — also applies a new pol version")
  items+=("$toggle")
  items+=("log|Live log|watch the log as it happens (Ctrl+C to come back)")
  items+=("config|Show config|print the config file, token included")
  items+=("edit|Edit config|change it in an editor; checked before it is saved")
  case "$kind" in
    reverse*) items+=("perf|Performance profile|balance / turbo / aggressive / throughput") ;;
    "direct server")
      items+=("ports|Public ports|what users connect to on this server")
      items+=("fec|Lost packets|rebuild lost packets, for games and calls on a bad route") ;;
  esac
  case "$kind" in
    *server) items+=("join|Join code|the code to paste on the Kharej server") ;;
  esac
  items+=("delete|Delete|remove this tunnel and its config")
  menu_list "${items[@]}"
  printf '   %s 0)%s Back\n' "$C_CYN" "$C_RESET"
}

tunnel_screen() {
  local n=$1 a
  while true; do
    if [ ! -f "$CFGDIR/$n.toml" ]; then return 0; fi
    draw_tunnel "$n"
    read -rp "$(printf '\n  choice (Enter = refresh): ')" a || return 0
    if [ "$a" = 0 ] || [ "${a,,}" = b ] || [ "${a,,}" = q ]; then return 0; fi
    case "$(menu_key "$a")" in
      restart) if systemctl restart "pol-$n.service"; then ok "restarted"; else err "restart failed"; fi; sleep 1 ;;
      stop) if systemctl stop "pol-$n.service"; then ok "stopped"; else err "stop failed"; fi; sleep 1 ;;
      start) if systemctl start "pol-$n.service"; then ok "started"; else err "start failed"; fi; sleep 1 ;;
      log) live_logs "$n" ;;
      config) section "$CFGDIR/$n.toml"; sed 's/^/    /' "$CFGDIR/$n.toml"; pause ;;
      edit) run_action edit_config "$n" ;;
      perf) run_action set_performance "$n" ;;
      ports) run_action set_direct_ports "$n" ;;
      fec) run_action set_fec "$n" ;;
      join) run_action show_join "$n" ;;
      delete) if confirm_delete "$n"; then a="$(cfg_get "$CFGDIR/$n.toml" peer_ip)"; remove_tunnel "$n"; ok "tunnel '$n' deleted"; unshare_peer "$a"; sleep 1; return 0; else sleep 1; fi ;;
      *) if [ -n "$a" ]; then err "choose a number from the list"; sleep 1; fi ;;
    esac
  done
}

# ---- tools ----
do_conntest() {
  ensure_installed || return 1
  local c
  section "Connection Test"
  hint "Runs every kind of tunnel between this server and another for real, and shows"
  hint "which carry traffic steadily, with round trip and speed. Nothing stays installed."
  echo
  choose c 1 \
    "iran|Iran|start here: this server makes the test link" \
    "kharej|Kharej|paste the link the Iran server printed" || return 1
  case "$c" in
    iran)
      local host=""
      ask_own_address host any || return 1
      "$BIN" -conntest -conntest-host "$host" ;;
    kharej)
      local link
      ask link "test link" "" || return 1
      if [ -z "$link" ]; then err "no link"; return 1; fi
      "$BIN" -conntest-join "$link" ;;
  esac
}


do_uninstall() {
  local n a count
  count="$(list_names | grep -c . || true)"
  section "Uninstall"
  warn "this removes pol, the poltunnel command, and all $count tunnel(s) with their configs"
  read -rp "  type 'uninstall' to confirm: " a || a=""
  if [ "$a" != uninstall ]; then say "cancelled — nothing was removed"; return 0; fi
  for n in $(list_names); do remove_tunnel "$n"; done
  rm -rf "$CFGDIR" "$BIN" "$MGR" "$LATEST_CACHE"
  ok "pol removed"
  exit 0
}

# Run one menu action; on failure say so and wait, then go back to the menu.
run_action() {
  local rc=0
  "$@" || rc=$?
  if [ $rc -ne 0 ]; then err "that step did not finish (exit $rc) — nothing else was changed"; fi
  pause || true
}

# ---- menus: one option per line, picked by its number ----
# menu_list "key|label|description" ... prints the list and remembers the keys
# in MENU_KEYS; menu_key <answer> turns the number typed back into its key.
MENU_KEYS=()
menu_list() {
  local i=1 o k l d
  MENU_KEYS=()
  for o in "$@"; do
    IFS='|' read -r k l d <<<"$o"
    MENU_KEYS+=("$k")
    printf '   %s%2d)%s %-20s %s%s%s\n' "$C_CYN" "$i" "$C_RESET" "$l" "$C_DIM" "$d" "$C_RESET"
    i=$((i + 1))
  done
}
menu_key() {
  if [[ "$1" =~ ^[0-9]+$ ]] && [ "$1" -ge 1 ] && [ "$1" -le ${#MENU_KEYS[@]} ]; then
    printf '%s' "${MENU_KEYS[$(($1 - 1))]}"
  fi
}

# ---- the main screen ----
NAMES=()
draw_main() {
  local n f kind via prof os host ip note
  clear 2>/dev/null || true
  banner
  host="$(hostname 2>/dev/null || true)"; ip="$(public_ip)"
  os="$(sed -n 's/^PRETTY_NAME="\(.*\)"/\1/p' /etc/os-release 2>/dev/null | head -1)"
  printf '  %sserver%s  %s  ·  %s  ·  %s %s\n' "$C_DIM" "$C_RESET" "${host:-?}" "${ip:-no route}" "${os:-Linux}" "$(uname -m)"
  note="$(update_note)"
  if [ -n "$note" ]; then printf '  %supdate%s  %s\n' "$C_DIM" "$C_RESET" "$note"; fi
  if [ -n "${NOTICE:-}" ]; then printf '  %s\n' "$NOTICE"; NOTICE=""; fi # e.g. the result of the automatic update

  section "TUNNELS"
  NAMES=()
  for n in $(list_names); do NAMES+=("$n"); done
  if [ ${#NAMES[@]} -eq 0 ]; then
    hint "none yet — choose 1 to create the first one"
    hint "(set up the Iran server first, then the Kharej server with its join code)"
  else
    printf '  %s%-12s %-15s %-9s %-11s %s%s\n' "$C_DIM" "NAME" "KIND" "VIA" "PROFILE" "STATE" "$C_RESET"
    for n in "${NAMES[@]}"; do
      f="$CFGDIR/$n.toml"
      kind="$(tunnel_kind "$f")"
      case "$kind" in
        direct*) via="$(cfg_get "$f" carrier)"; prof="-" ;;
        *) via="$(cfg_get "$f" transport)"; prof="$(cfg_get "$f" performance)" ;;
      esac
      tunnel_state "$n"
      printf '  %-12s %-15s %-9s %-11s %s%s%s\n' "${n:0:12}" "$(kind_label "$kind")" "${via:-?}" "${prof:-balance}" "$ST_COLOR" "$ST_TEXT" "$C_RESET"
    done
    if [ -n "$(stale_tunnels)" ]; then
      printf '  %s! some tunnels still run the previous pol version — choose 2, open one and restart it%s\n' "$C_YEL" "$C_RESET"
    fi
  fi

  section "MENU"
  menu_list \
    "new|New tunnel|create a reverse or direct tunnel" \
    "manage|Manage a tunnel|restart, log, config, profile, join code, delete" \
    "conntest|Connection test|which kinds of tunnel work between the two servers" \
    "update|Install / update|get the newest pol and this menu" \
    "uninstall|Uninstall|remove pol and every tunnel"
  printf '   %s 0)%s Exit\n' "$C_CYN" "$C_RESET"
  if [ -x "$MGR" ]; then printf '\n  %sreopen this menu any time with: poltunnel%s\n' "$C_DIM" "$C_RESET"; fi
}

# manage_tunnel — pick a tunnel (asked only when there is more than one) and
# open its screen
manage_tunnel() {
  local n a items=() names=()
  for n in $(list_names); do names+=("$n"); done
  if [ ${#names[@]} -eq 0 ]; then
    warn "there are no tunnels yet — choose 1 (New tunnel) first"
    pause || true
    return 0
  fi
  if [ ${#names[@]} -eq 1 ]; then tunnel_screen "${names[0]}"; return 0; fi
  while true; do
    clear 2>/dev/null || true
    banner
    section "Which tunnel?"
    items=()
    for n in "${names[@]}"; do
      tunnel_state "$n"
      items+=("$n|$n|$(kind_label "$(tunnel_kind "$CFGDIR/$n.toml")")   $ST_TEXT")
    done
    menu_list "${items[@]}"
    printf '   %s 0)%s Back\n' "$C_CYN" "$C_RESET"
    read -rp "$(printf '\n  choice: ')" a || return 0
    if [ "$a" = 0 ] || [ -z "$a" ]; then return 0; fi
    n="$(menu_key "$a")"
    if [ -n "$n" ]; then tunnel_screen "$n"; return 0; fi
    err "choose a number from the list"; sleep 1
  done
}

menu() {
  local c
  refresh_latest || true
  while true; do
    draw_main
    read -rp "$(printf '\n  choice: ')" c || { echo; exit 0; } # exit cleanly on EOF (non-interactive)
    if [ "$c" = 0 ] || [ "${c,,}" = q ] || [ "${c,,}" = exit ]; then exit 0; fi
    # A failing action must report and return to the menu, not exit the script
    # (under `set -e` any non-zero return here used to close the menu silently).
    case "$(menu_key "$c")" in
      new) run_action do_create ;;
      manage) manage_tunnel || true ;;
      conntest) run_action do_conntest ;;
      update) run_action do_install; rm -f "$LATEST_CACHE"; refresh_latest || true ;;
      uninstall) run_action do_uninstall ;;
      *) if [ -n "$c" ]; then err "choose a number from the list"; sleep 1; fi ;;
    esac
  done
}

need_root
# The menu is interactive. When the script is piped in (`curl | sudo bash`),
# stdin is the pipe, so read the answers from the terminal instead; with no
# terminal at all, say how to run it rather than spin.
# Everything runs from one function called on the last line: bash has read the
# whole call before it runs, so reattaching stdin to the terminal below is safe
# even when the script itself arrived on stdin (`curl ... | sudo bash`).
main() {
  # Non-interactive commands, for piping onto a headless server without the
  # menu (which needs a terminal and otherwise looks frozen while it waits):
  #   curl -fsSL URL | sudo bash -s -- update     # install or update pol + the menu
  case "${1:-}" in
    install|update)
      if do_install; then exit 0; else exit 1; fi
      ;;
    "" ) ;; # no argument: fall through to the interactive menu
    * )
      err "unknown command: $1"
      say "use:  update   (install/update non-interactively), or no argument for the menu"
      exit 1
      ;;
  esac
  if [ ! -t 0 ]; then
    if { : </dev/tty; } 2>/dev/null; then
      exec </dev/tty
    else
      err "no terminal to show the menu on. To install or update without the menu, run:"
      say "  curl -fsSL $REL_URL | sudo bash -s -- update"
      say "or, with a terminal, for the menu:  sudo poltunnel"
      exit 1
    fi
  fi
  # Run through the one-liner (curl ... | sudo bash) rather than as the
  # installed `poltunnel`: install or update first — that is what the
  # one-liner is for — then show the menu. Up to date = only the menu is
  # refreshed, no binary download.
  case "$0" in
    "$MGR" | */poltunnel | poltunnel) ;;
    *)
      say "${C_B}checking for updates ...${C_RESET}"
      if do_install; then
        # go on in the installed menu: this copy may be newer than the release,
        # and offer things the released program does not know yet
        if [ -x "$MGR" ]; then exec "$MGR"; fi
        NOTICE="${C_GRN}✓${C_RESET} up to date: $("$BIN" -version 2>/dev/null)"
      else
        NOTICE="${C_YEL}!${C_RESET} automatic update failed (see above) — choose 4 to retry"
        pause || true
      fi
      ;;
  esac
  menu
}
main "$@"
