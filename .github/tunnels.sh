#!/usr/bin/env bash
# Runs the built program as a user would: two "servers" (network namespaces)
# joined by a cable, a web service on the Kharej side, users on the Iran side.
# The unit tests cannot cover this: a direct tunnel needs root and a real TUN.
#   sudo bash .github/tunnels.sh ./pol
set -euo pipefail
POL="$(realpath "$1")"
W="$(mktemp -d)"
PIDS=()
cleanup() {
  for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null || true; done
  ip netns del iran 2>/dev/null || true
  ip netns del kharej 2>/dev/null || true
}
trap cleanup EXIT
cd "$W"
"$POL" -version
uname -m

ip netns add iran
ip netns add kharej
ip link add c0 netns iran type veth peer name c1 netns kharej
ip -n iran addr add 10.77.0.1/24 dev c0
ip -n kharej addr add 10.77.0.2/24 dev c1
ip -n iran addr add fd77::1/64 dev c0 nodad
ip -n kharej addr add fd77::2/64 dev c1 nodad
for n in iran kharej; do ip -n $n link set lo up; done
ip -n iran link set c0 up
ip -n kharej link set c1 up

mkdir www
head -c 20000000 /dev/urandom > www/file
want="$(sha256sum < www/file)"
ip netns exec kharej python3 -m http.server 9000 --directory www > /dev/null 2>&1 &
PIDS+=($!)

failed=0
check() { # check <name> : both configs are in place
  local s c got="" i
  ip netns exec iran "$POL" -c iran.toml > iran.log 2>&1 &
  s=$!
  sleep 0.5
  ip netns exec kharej "$POL" -c kharej.toml > kharej.log 2>&1 &
  c=$!
  PIDS+=("$s" "$c")
  for i in $(seq 20); do
    sleep 0.5
    got="$(ip netns exec iran curl -s -m 20 http://127.0.0.1:8000/file | sha256sum || true)"
    if [ "$got" = "$want" ]; then break; fi
  done
  if [ "$got" = "$want" ]; then
    echo "ok      $1"
  else
    echo "FAILED  $1"
    sed 's/^/   iran:   /' iran.log | tail -8
    sed 's/^/   kharej: /' kharej.log | tail -8
    failed=1
  fi
  kill "$s" "$c" 2>/dev/null || true
  wait "$s" "$c" 2>/dev/null || true
}

token="$("$POL" -gen-token)"
for t in tcp tcpmux ws wsmux wss wssmux spoof spoofmux; do
  common="transport = \"$t\"
token = \"$token\"
encryption = true"
  printf '[server]\nbind_addr = "0.0.0.0:3080"\nports = ["8000=9000"]\n%s\n' "$common" > iran.toml
  printf '[client]\nremote_addr = "10.77.0.1:3080"\n%s\n' "$common" > kharej.toml
  check "reverse $t"
done
for c in udp pck sni icmp gre grekey gretap ipip fou gue gre6 udp/IPv6; do
  carrier=${c%/*}
  iran=10.77.0.1
  case "$c" in gre6 | */IPv6) iran="[fd77::1]" ;; esac
  common="token = \"$token\"
tun_name = \"pol0\"
carrier = \"$carrier\"
fec_data = 10
fec_parity = 3"
  if [ "$carrier" = sni ]; then common+=$'\n'"sni_domain = \"www.example.com\""; fi
  printf '[direct]\nrole = "server"\nbind_addr = "0.0.0.0:3090"\nlocal_ip = "10.200.0.1"\npeer_ip = "10.200.0.2"\nports = ["8000=9000"]\n%s\n' "$common" > iran.toml
  printf '[direct]\nrole = "client"\nremote_addr = "%s:3090"\nlocal_ip = "10.200.0.2"\npeer_ip = "10.200.0.1"\n%s\n' "$iran" "$common" > kharej.toml
  check "direct $c"
done
exit $failed
