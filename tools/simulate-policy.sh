#!/bin/sh
# Host-side simulation of the Tor gateway traffic policy.
#
# Runs the rendered nftables table inside a throwaway network namespace with a
# synthetic AP interface, a synthetic AP client and a synthetic LAN peer, then
# checks that:
#   * client TCP is redirected to the local TransPort (9040)
#   * client DNS is redirected to the local resolver (53)
#   * UDP, ICMP, IPv6 and private/LAN destinations are dropped
#   * TransPort 9040 is not reachable from the LAN, while SSH is
#   * unsolicited LAN traffic to a closed port is dropped
#
# No root and no change to the real host network is required: the script
# re-executes itself with `unshare -rn`.  The fake "Tor", DNS and SSH listeners
# run inside the namespace.
#
# Usage:
#   tools/simulate-policy.sh [/etc/nftables.d/50-tor-gateway.nft]
#
# Environment: AP_IFACE (default wlan0), UPLINK_IFACE (default end0).

set -eu

# `unshare -r` gives a root shell with a minimal PATH; make sure the tools
# used below are reachable regardless of how the script was invoked.
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export PATH

NFT=${NFT:-/usr/sbin/nft}
[ -x "$NFT" ] || NFT=nft

NFT_FILE=${1:-/etc/nftables.d/50-tor-gateway.nft}
AP_IFACE=${AP_IFACE:-wlan0}
UPLINK_IFACE=${UPLINK_IFACE:-end0}
AP_IP=10.42.0.1
CLIENT_IP=10.42.0.10
LAN_IP=192.168.1.1
HOST_LAN_IP=192.168.1.130

if [ ! -r "$NFT_FILE" ]; then
    echo "FAIL: cannot read $NFT_FILE" >&2
    exit 1
fi

# Always run inside a throwaway network namespace, even as root: this script
# creates veth pairs and flushes the ruleset, and must never touch the real
# host network.
if [ "${TOR_GATEWAY_SIM_NS:-0}" != "1" ]; then
    if ! command -v unshare >/dev/null 2>&1; then
        echo "FAIL: 'unshare' is required to isolate the simulation" >&2
        exit 1
    fi
    exec unshare -rn -- env TOR_GATEWAY_SIM_NS=1 "$0" "$@"
fi

TMP=$(mktemp -d)
CLIENT_NS_PID=""
LAN_NS_PID=""
SERVERS=""
cleanup() {
    [ -n "$CLIENT_NS_PID" ] && kill "$CLIENT_NS_PID" 2>/dev/null || true
    [ -n "$LAN_NS_PID" ] && kill "$LAN_NS_PID" 2>/dev/null || true
    for pid in $SERVERS; do kill "$pid" 2>/dev/null || true; done
    rm -rf "$TMP"
}
trap cleanup EXIT

# ---------------------------------------------------------------------------
# Fake local services (stand-ins for Tor TransPort, dnsmasq and sshd)
# ---------------------------------------------------------------------------

cat >"$TMP/tor.py" <<'PY'
import socket, sys, threading

def serve(port, banner):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", port))
    srv.listen(8)
    while True:
        conn, _ = srv.accept()
        try:
            conn.sendall(banner)
        finally:
            conn.close()

threading.Thread(target=serve, args=(9040, b"SIM-TOR-PROXY\n"), daemon=True).start()
threading.Thread(target=serve, args=(22, b"SIM-SSH\n"), daemon=True).start()
threading.Event().wait()
PY

cat >"$TMP/dns.py" <<'PY'
import socket, struct

srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
srv.bind(("0.0.0.0", 53))
while True:
    data, peer = srv.recvfrom(2048)
    if len(data) < 12:
        continue
    tid = data[:2]
    # Header: QR=1, RD=1, RA=1, 1 question, 1 answer.
    header = tid + struct.pack("!HHHHH", 0x8180, 1, 1, 0, 0)
    question = data[12:]
    answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + bytes([1, 2, 3, 4])
    srv.sendto(header + question + answer, peer)
PY

# ---------------------------------------------------------------------------
# Client-side checks (run inside the client / LAN namespaces)
# ---------------------------------------------------------------------------

cat >"$TMP/client.py" <<'PY'
import socket, struct, sys

results = []

def record(name, ok, detail):
    results.append((name, ok, detail))
    print(("CLIENT PASS " if ok else "CLIENT FAIL ") + name + " (" + detail + ")",
          flush=True)

def expect_text(name, host, port, want, timeout=4.0):
    try:
        s = socket.create_connection((host, port), timeout=timeout)
        s.settimeout(timeout)
        data = s.recv(64)
        s.close()
    except OSError as exc:
        record(name, False, "connection failed: %s" % exc)
        return
    record(name, data.startswith(want), "received %r" % data)

def expect_refused(name, host, port, timeout=4.0):
    try:
        s = socket.create_connection((host, port), timeout=timeout)
        s.close()
    except socket.timeout:
        record(name, True, "no answer within %.1fs" % timeout)
    except OSError as exc:
        record(name, True, "blocked: %s" % exc)
    else:
        record(name, False, "connection unexpectedly succeeded")

def dns_query(host, name, timeout=4.0):
    tid = 0x4242
    pkt = struct.pack("!HHHHHH", tid, 0x0100, 1, 0, 0, 0)
    for part in name.split("."):
        pkt += bytes([len(part)]) + part.encode()
    pkt += b"\x00" + struct.pack("!HH", 1, 1)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.sendto(pkt, (host, 53))
        data, _ = s.recvfrom(2048)
    except OSError as exc:
        return False, "no reply: %s" % exc
    finally:
        s.close()
    if len(data) < 12:
        return False, "short reply"
    answers = struct.unpack("!HHHHHH", data[:12])[3]
    tail = data[-4:]
    return answers >= 1 and tail == bytes([1, 2, 3, 4]), "answers=%d tail=%r" % (answers, tail)

def expect_timeout(name, family, socktype, host, port, payload=b"x", timeout=2.5):
    s = socket.socket(family, socktype)
    s.settimeout(timeout)
    try:
        if socktype == socket.SOCK_STREAM:
            s.connect((host, port))
            record(name, False, "connection unexpectedly succeeded")
        else:
            s.sendto(payload, (host, port))
            try:
                data, _ = s.recvfrom(512)
                record(name, False, "unexpected reply %r" % data)
            except socket.timeout:
                record(name, True, "no reply within %.1fs" % timeout)
    except socket.timeout:
        record(name, True, "no answer within %.1fs" % timeout)
    except OSError as exc:
        record(name, True, "blocked: %s" % exc)
    finally:
        s.close()

def icmp_echo(host, timeout=2.5):
    pkt = struct.pack("!BBHHH", 8, 0, 0, 0x1234, 1) + b"simulate"
    checksum = 0
    for i in range(0, len(pkt), 2):
        word = pkt[i] + (pkt[i + 1] << 8 if i + 1 < len(pkt) else 0)
        checksum += word
    checksum = (checksum >> 16) + (checksum & 0xFFFF)
    checksum += checksum >> 16
    pkt = pkt[:2] + struct.pack("!H", ~checksum & 0xFFFF) + pkt[4:]
    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    s.settimeout(timeout)
    try:
        s.sendto(pkt, (host, 0))
        try:
            s.recvfrom(1024)
            return False, "ICMP reply received"
        except socket.timeout:
            return True, "no ICMP reply within %.1fs" % timeout
    finally:
        s.close()

mode = sys.argv[1]

if mode == "client":
    expect_text("tcp_redirect", "203.0.113.10", 80, b"SIM-TOR-PROXY")

    ok, detail = dns_query("8.8.8.8", "sim.test")
    record("dns_redirect", ok, detail)

    expect_timeout("udp_drop", socket.AF_INET, socket.SOCK_DGRAM, "203.0.113.10", 443)
    expect_timeout("private_lan_drop", socket.AF_INET, socket.SOCK_STREAM, "192.168.1.130", 80)
    expect_timeout("ipv6_drop", socket.AF_INET6, socket.SOCK_DGRAM, "fd00:1::1", 9999)

    ok, detail = icmp_echo("203.0.113.10")
    record("icmp_drop", ok, detail)

elif mode == "lan":
    expect_text("lan_ssh_allowed", "192.168.1.130", 22, b"SIM-SSH")
    expect_refused("lan_transport_blocked", "192.168.1.130", 9040)
    expect_refused("lan_unknown_port_dropped", "192.168.1.130", 8080)
else:
    record("unknown_mode", False, mode)

with open(sys.argv[2], "w") as handle:
    for name, ok, detail in results:
        handle.write("%s %s %s\n" % (name, "PASS" if ok else "FAIL", detail))
sys.exit(0 if all(ok for _, ok, _ in results) else 1)
PY

cat >"$TMP/client.sh" <<EOF
#!/bin/sh
set -eu
while [ ! -f "$TMP/ready" ]; do sleep 0.1; done
ip link set lo up
ip link set cli0 up
ip addr add $CLIENT_IP/24 dev cli0
ip route add default via $AP_IP dev cli0
ip route add 192.168.1.0/24 via $AP_IP dev cli0
ip -6 addr add fd00:1::2/64 dev cli0 nodad
python3 "$TMP/client.py" client "$TMP/results-client"
EOF

cat >"$TMP/lan.sh" <<EOF
#!/bin/sh
set -eu
while [ ! -f "$TMP/ready" ]; do sleep 0.1; done
ip link set lo up
ip link set lan0 up
ip addr add $LAN_IP/24 dev lan0
python3 "$TMP/client.py" lan "$TMP/results-lan"
EOF

# ---------------------------------------------------------------------------
# Gateway side: build the topology
# ---------------------------------------------------------------------------

ip link set lo up
ip link add "$AP_IFACE" type veth peer name cli0
ip link add "$UPLINK_IFACE" type veth peer name lan0
ip addr add "$AP_IP/24" dev "$AP_IFACE"
ip -6 addr add fd00:1::1/64 dev "$AP_IFACE" nodad
ip addr add "$HOST_LAN_IP/24" dev "$UPLINK_IFACE"
ip link set "$AP_IFACE" up
ip link set "$UPLINK_IFACE" up

unshare -n sh "$TMP/client.sh" &
CLIENT_NS_PID=$!
unshare -n sh "$TMP/lan.sh" &
LAN_NS_PID=$!
sleep 0.4
ip link set cli0 netns "$CLIENT_NS_PID"
ip link set lan0 netns "$LAN_NS_PID"

python3 "$TMP/tor.py" >"$TMP/servers.log" 2>&1 &
SERVERS=$SERVERS" $!"
python3 "$TMP/dns.py" >"$TMP/dns.log" 2>&1 &
SERVERS=$SERVERS" $!"

sleep 0.7
"$NFT" flush ruleset
"$NFT" -f "$NFT_FILE"

touch "$TMP/ready"

set +e
wait "$CLIENT_NS_PID"
CLIENT_RC=$?
wait "$LAN_NS_PID"
LAN_RC=$?
set -e
CLIENT_NS_PID=""
LAN_NS_PID=""

COUNTERS=$("$NFT" list counters table inet tor_gateway 2>/dev/null || true)

fail=0
check() {
    name=$1
    value=$2
    minimum=$3
    if [ "${value:-0}" -ge "$minimum" ]; then
        echo "COUNTER PASS $name=$value"
    else
        echo "COUNTER FAIL $name=$value (expected >= $minimum)"
        fail=1
    fi
}

for pair in tcp_redirect:1 dns_redirect:1 udp_drop:1 icmp_drop:1 \
            ipv6_drop:1 private_drop:1 input_drop:1 tor_lan_drop:1; do
    name=${pair%%:*}
    minimum=${pair##*:}
    packets=$(printf '%s\n' "$COUNTERS" | awk -v n="$name" '
        $1 == "counter" && $2 == n { found = 1; next }
        found && $1 == "packets" { print $2; exit }')
    check "$name" "$packets" "$minimum"
done

for f in "$TMP/results-client" "$TMP/results-lan"; do
    if [ -f "$f" ] && grep -q " FAIL " "$f"; then
        fail=1
    fi
done

if [ "$CLIENT_RC" -ne 0 ] || [ "$LAN_RC" -ne 0 ]; then
    fail=1
fi

if [ "$fail" -eq 0 ]; then
    echo "SUMMARY PASS: traffic policy behaves as configured"
    exit 0
fi
echo "SUMMARY FAIL: see CLIENT/COUNTER lines above"
exit 1
