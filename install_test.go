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
