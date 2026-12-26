#!/bin/bash
# Intended ONLY for the disposable, offline QEMU guest. Actual artifact
# fixture deployment + systemd transient service for isolated application state.
set -Eeuo pipefail
umask 077
[[ $(id -u) == 0 && $(cat /proc/1/comm) == systemd && $(systemd-detect-virt) == qemu ]] || { echo 'REFUSE: not the QEMU systemd guest'; exit 78; }
[[ $# == 1 && $1 == /* && -d $1 ]] || { echo "Usage: install-guest-lab-test.sh /absolute/verified-guest-payload" >&2; exit 2; }
BASE=$(realpath -e -- "$1")
[[ -f "$BASE/p1/manifest.json" && -f "$BASE/p1/manifest.sig" && -f "$BASE/p2/manifest.json" && -f "$BASE/p2/manifest.sig" && -f "$BASE/release.pub" && -f "$BASE/install.sh" ]] || { echo "Incomplete verified guest payload" >&2; exit 2; }
[[ $(ls /sys/class/net) == lo ]] || { echo 'REFUSE: non-loopback guest interface'; exit 78; }
ROOT=$(mktemp -d /tmp/onyx-guest-test.XXXXXX); SUF=${ROOT##*.}; UNIT=onyx-guest-native-$SUF.service; OWNED=0; NSA=onyxqa-a-$SUF; NSB=onyxqa-b-$SUF; MADE=()
cleanup(){ local rc=$?; if ((rc)); then for log in install init update awg-a awg-b; do if [[ -f $ROOT/$log.log ]]; then echo "LAB $log.log"; tail -10 "$ROOT/$log.log"; fi; done; if ((OWNED)); then journalctl -u "$UNIT" -n 10 --no-pager || true; fi; fi; if ((OWNED)); then systemctl stop "$UNIT" 2>/dev/null || true; fi; for n in "${MADE[@]}"; do for p in $(ip netns pids "$n" 2>/dev/null); do kill "$p" 2>/dev/null || true; done; ip netns del "$n" 2>/dev/null || true; done; rm -rf -- "$ROOT"; }
trap cleanup EXIT
mkdir -m700 "$ROOT/active"; touch "$ROOT/active/.onyx-fixture"
# Copy the updater out of the read-only ISO to a trusted private execution path.
cp "$BASE/p1/files/bin/onyx-updater" "$ROOT/updater"; chmod 700 "$ROOT/updater"
common=(--updater "$ROOT/updater" --release-root "$ROOT/active" --public-key "$BASE/release.pub")
bash "$BASE/install.sh" --fixture "${common[@]}" --package "$BASE/p1" > "$ROOT/install.log" 2>&1
cmp "$ROOT/active/current/bin/onyx-panel" "$BASE/p1/files/bin/onyx-panel"
echo 'GUEST PASS actual signed artifact installation in isolated tree'
PANEL="$ROOT/active/current/bin/onyx-panel"; printf 'synthetic-guest-qa-password\n' | "$PANEL" --root "$ROOT/state" --init-local > "$ROOT/init.log" 2>&1
# Test actual systemd, not the production unit; state is explicitly isolated.
systemd-run --quiet --unit "$UNIT" --property=Type=exec --property=Restart=no --property=StartLimitIntervalSec=0 "$PANEL" --root "$ROOT/state" --listen 127.0.0.1:8090 --panel-path /panel-test >/dev/null
OWNED=1
http_ok(){ python3 - <<'PY'
import urllib.request
with urllib.request.urlopen('http://127.0.0.1:8090/panel-test/login',timeout=3) as r:
 assert r.status==200 and r.geturl().endswith('/panel-test/login'); b=r.read(); assert b'id="loginForm"' in b and b'name="password"' in b
PY
}
for i in {1..15}; do if http_ok 2>/dev/null; then break; fi; sleep 1; done
http_ok; systemctl is-active --quiet "$UNIT"; first=$(systemctl show "$UNIT" -p MainPID --value); test "$first" -gt 1; test "$(readlink /proc/$first/exe)" = "$(realpath "$PANEL")"
echo 'GUEST PASS real systemd service start and HTTP login endpoint'
auth_smoke(){ python3 - "$ROOT/session-cookies" "$1" <<'PYCODE'
import http.cookiejar, json, os, sys, urllib.parse, urllib.request
path,mode=sys.argv[1:]; jar=http.cookiejar.MozillaCookieJar(path)
if mode=='resume': jar.load(ignore_discard=True,ignore_expires=True)
client=urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPCookieProcessor(jar))
base='http://127.0.0.1:8090/panel-test'
if mode=='login':
 body=urllib.parse.urlencode({'user':'admin','password':'synthetic-guest-qa-password'}).encode()
 req=urllib.request.Request(base+'/login',data=body,headers={'Content-Type':'application/x-www-form-urlencoded','X-Onyx-Async':'1'})
 with client.open(req,timeout=8) as response:
  result=json.load(response); assert response.status==200 and result.get('ok') is True
 jar.save(ignore_discard=True,ignore_expires=True); os.chmod(path,0o600)
with client.open(base+'/dashboard',timeout=5) as response:
 assert response.status==200 and response.geturl().endswith('/dashboard') and b'data-role="admin"' in response.read()
PYCODE
}
auth_smoke login
echo 'GUEST PASS actual admin authentication and dashboard'
bash "$BASE/install.sh" --fixture "${common[@]}" --package "$BASE/p2" > "$ROOT/update.log" 2>&1
grep -q 'Guest-only lab update version 2' "$ROOT/active/current/docs/lab-note.txt"
systemctl restart "$UNIT"; for i in {1..15}; do if http_ok 2>/dev/null; then break; fi; sleep 1; done
http_ok; systemctl is-active --quiet "$UNIT"; second=$(systemctl show "$UNIT" -p MainPID --value); test "$second" -gt 1; test "$second" != "$first"; test "$(readlink /proc/$second/exe)" = "$(realpath "$PANEL")"; echo 'GUEST PASS actual incremental update + real systemd restart + HTTP smoke'
auth_smoke resume
echo 'GUEST PASS authenticated session persisted across real service restart'
systemctl stop "$UNIT"; if systemctl is-active --quiet "$UNIT"; then exit 1; fi
if http_ok 2>/dev/null; then echo 'FAIL service still answers'; exit 1; fi
echo 'GUEST PASS real systemd stop and listener closed'
# Real AWG userspace transport, solely between two local net namespaces.
# This does not constitute a real host product installation or outside traffic.
if ! test -c /dev/net/tun; then modprobe tun 2>/dev/null || true; fi
if ! test -c /dev/net/tun; then echo 'GUEST SKIP AWG: /dev/net/tun not available'; exit 0; fi
if ! command -v ip >/dev/null || ! command -v ping >/dev/null; then echo 'GUEST SKIP AWG: iproute2/iputils missing'; exit 0; fi
GOAWG="$ROOT/amneziawg-go"; AWG="$ROOT/awg"; cp "$BASE/p1/files/assets/amneziawg-go-linux-amd64" "$GOAWG"; cp "$BASE/p1/files/assets/awg-linux-amd64" "$AWG"; chmod 755 "$GOAWG" "$AWG"
for ns in "$NSA" "$NSB"; do if ip netns list | grep -qw "$ns"; then echo 'Unexpected existing test namespace'; exit 1; fi; ip netns add "$ns"; MADE+=("$ns"); ip -n "$ns" link set lo up; done
ip link add onyxvqa type veth peer name onyxvqb; ip link set onyxvqa netns "$NSA"; ip link set onyxvqb netns "$NSB"
ip -n "$NSA" addr add 192.0.2.1/30 dev onyxvqa; ip -n "$NSB" addr add 192.0.2.2/30 dev onyxvqb
ip -n "$NSA" link set onyxvqa up; ip -n "$NSB" link set onyxvqb up
"$AWG" genkey > "$ROOT/a.key"; "$AWG" genkey > "$ROOT/b.key"; "$AWG" pubkey < "$ROOT/a.key" > "$ROOT/a.pub"; "$AWG" pubkey < "$ROOT/b.key" > "$ROOT/b.pub"; "$AWG" genpsk > "$ROOT/psk"; "$AWG" genkey > "$ROOT/hpk"
makeconf(){ local side=$1 peer=$2 port=$3 endpoint=$4 addr=$5 mode=$6; cat <<CONF
[Interface]
PrivateKey = $(cat "$ROOT/$side.key")
ListenPort = $port
Jc = 3
Jmin = 45
Jmax = 100
S1 = 30
S2 = 55
S3 = 20
S4 = 15
H1 = 100000007
H2 = 600000007
H3 = 1100000007
H4 = 1600000007
CONF
if [[ "$mode" == 31 ]]; then cat <<CONF
I1 = <r 64>
HeaderProtectionKey = $(cat "$ROOT/hpk")
ContentPaddingAddition = 12-24
RekeyAfterTime = 110-135
RekeyTimeout = 4-7
RejectAfterTime = 175-235
KeepaliveTimeout = 9-14
MaxHandshakeAttempts = 20-30
RandomTrailers = on
DisableCookies = on
CONF
fi
cat <<CONF
[Peer]
PublicKey = $(cat "$ROOT/$peer.pub")
PresharedKey = $(cat "$ROOT/psk")
AllowedIPs = $addr/32
Endpoint = $endpoint
CONF
}
for mode in 20 31; do
 A=awqaA$mode; B=awqaB$mode
 ip netns exec "$NSA" "$GOAWG" "$A" > "$ROOT/awg-a.log" 2>&1
 ip netns exec "$NSB" "$GOAWG" "$B" > "$ROOT/awg-b.log" 2>&1
 for i in {1..20}; do if ip netns exec "$NSA" "$AWG" show "$A" >/dev/null 2>&1 && ip netns exec "$NSB" "$AWG" show "$B" >/dev/null 2>&1; then break; fi; sleep .25; done
 makeconf a b 51820 192.0.2.2:51821 198.51.100.2 "$mode" > "$ROOT/a.conf"
 makeconf b a 51821 192.0.2.1:51820 198.51.100.1 "$mode" > "$ROOT/b.conf"
 ip netns exec "$NSA" "$AWG" setconf "$A" "$ROOT/a.conf"
 ip netns exec "$NSB" "$AWG" setconf "$B" "$ROOT/b.conf"
 ip -n "$NSA" addr add 198.51.100.1/30 dev "$A"; ip -n "$NSB" addr add 198.51.100.2/30 dev "$B"
 ip -n "$NSA" link set "$A" up; ip -n "$NSB" link set "$B" up
 ip netns exec "$NSA" ping -c3 -W3 198.51.100.2 >/dev/null
 ip netns exec "$NSB" ping -c3 -W3 198.51.100.1 >/dev/null
 ip netns exec "$NSA" "$AWG" show "$A" latest-handshakes | awk '{if ($2>0) ok=1} END{exit !ok}'
 ip netns exec "$NSB" "$AWG" show "$B" latest-handshakes | awk '{if ($2>0) ok=1} END{exit !ok}'
 echo "GUEST PASS AWG $mode actual bidirectional ICMP and handshake"
 ip -n "$NSA" link del "$A"; ip -n "$NSB" link del "$B"
 sleep 1
done
