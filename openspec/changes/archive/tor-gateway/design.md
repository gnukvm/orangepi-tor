## Context

The target platform is an Orange Pi 4 Pro 4 GB with the vendor image `Orangepi4pro_1.0.8_debian_bookworm_server_linux6.6.98` (Debian 12, arm64, kernel `6.6.98-sun60iw2`, A733). The image already contains `hostapd 2.10`, `iw`, `rfkill`, `nftables`, `dnsmasq`, `NetworkManager`, `wpa_supplicant`, `chrony`, `python3.11`; `tor` is missing. The Wi-Fi interface is `wlan0` (AIC8800), the uplink in the local network `192.168.1.0/24` is called `end0` (determined by the IPv4 default route); the Pi itself is reachable over SSH as `192.168.1.130`.

The task is not privacy or anonymity but circumvention: AP clients must get internet only through Tor with WebTunnel. NAT is not used. The tested bridge has `ver=0.0.7`; the `webtunnel v0.0.7` client is built for `arm64`, full Tor bootstrap and egress through `SocksPort` are verified. `bridges/webtunnel` may contain multiple lines; bridge availability does not need to be checked at deployment time.

## Goals / Non-Goals

**Goals:**

- Reproducibly bring up a 2.4 GHz AP on `wlan0` and serve DHCP/DNS in `10.42.0.0/24`.
- Redirect client TCP and DNS to Tor without NAT, with `ip_forward=0` as a cheap fail-closed.
- Block UDP (except DNS/DHCP), ICMP, IPv6, and access to private networks, including `192.168.1.0/24`.
- Use stock Debian Tor and one or more WebTunnel bridges through the shipped `webtunnel-client`.
- Make the Python script idempotent and suitable for a fresh OS.
- Provide verifiable `--check`, `--dry-run`, `--verify` modes and a manual checklist for a client.

**Non-Goals:**

- 5 GHz, scan-based channel selection, automatic rotation, and bridge health-check.
- Anonymity, correlation protection, captive portal, client authorization.
- NAT/masquerade, IPv6 for clients, client access to the local network.
- Replacing the vendor kernel, the AIC8800 driver, or the OS image.
- Full automation of verification from a real Wi-Fi client without a physical client.

## Decisions

### 1. AP via `hostapd`, not `create_ap`

`create_ap` exists in the image but by default builds NAT/forward and pulls in extra dependencies. A Tor gateway needs a predictable AP without NAT, so we use `hostapd` directly and a separate `dnsmasq`.

Alternative: `create_ap --no-virt` with manual rule edits. Rejected: it is harder to guarantee idempotency and the absence of NAT.

### 2. DHCP and DNS via `dnsmasq`, DNS into Tor

`dnsmasq` serves DHCP and the DNS cache but does not go to upstream DNS:

```text
client → 10.42.0.1:53 (dnsmasq) → 127.0.0.1:5353 (Tor DNSPort) → Tor
```

`no-resolv` and `server=127.0.0.1#5353` ensure dnsmasq does not use `/etc/resolv.conf`. nftables additionally intercepts DNS on port 53 from clients, even if they ignore DHCP and go to `8.8.8.8`.

Alternative: only nftables REDIRECT DNS straight to Tor DNSPort, without dnsmasq. Rejected: DHCP and a cache are needed; the hybrid is more convenient and robust.

### 3. nftables: REDIRECT without NAT, `ip_forward=0`

We use the `inet tor_gateway` table with two prerouting chains:

`prerouting_filter` (`type filter hook prerouting priority mangle`) — the whole
blocking policy, always evaluated and before NAT:

- DHCP from `wlan0` — allow before the private-address rule (DHCPDISCOVER is
  broadcast, i.e. it falls into `240.0.0.0/4`);
- DNS UDP/TCP 53 from clients — allow (the NAT chain will redirect it);
- private and service addresses (`10/8`, `172.16/12`, `192.168/16`, `169.254/16`,
  `127/8`, multicast) — `drop` strictly **before** the TCP redirect, otherwise a
  client could reach `192.168.1.0/24` through the Tor exit node;
- the rest of TCP — allow (the NAT chain will redirect it);
- the rest of UDP, ICMP, and IPv6 — `drop`.

`prerouting` (`type nat hook prerouting priority dstnat`) — redirects only:
DNS UDP/TCP 53 → `redirect to :53` on `10.42.0.1`, the rest of TCP →
`redirect to :9040` (Tor TransPort). There is no `drop` in the nat chain.

Reason for the split: by the netfilter contract, rules in a `nat` chain are
guaranteed to run only for the first packet of a flow, so blocking UDP/ICMP/IPv6/
private addresses there is unreliable. A filter chain with priority `mangle` is
evaluated always and before `dstnat`.

`ip_forward=0` does not interfere with `REDIRECT`: after the destination is
rewritten, the packet becomes local and enters the input chain, not forward.
Additionally, the forward chain has policy `drop` as a safety net.

Why not NAT: NAT would give direct egress if Tor went down. Without NAT and with
`ip_forward=0`, when Tor goes down the client simply gets no internet.

The policy is verified without root in a disposable network namespace:
`tools/simulate-policy.sh` brings up a fake AP client and LAN peer and checks
redirects, all blocks, unreachability of `:9040` from the LAN, and SSH
availability.

### 4. `TransPort 0.0.0.0:9040`

The user chose `0.0.0.0:9040`. This removes the race where Tor starts before
`10.42.0.1` appears on `wlan0`. To keep the port from being exposed in the LAN,
the input chain explicitly drops `tcp dport 9040` on the uplink interface
(`end0`). `SocksPort` and `DNSPort` stay on loopback.

Alternative: `10.42.0.1:9040` — cleaner, but requires a strict
`wlan0-ip.service` → `tor@default` order. Kept as a possible tightening later.

### 5. Tor and WebTunnel bridges

Tor is the stock Debian package (`0.4.9.x` after `apt-get update`), the config is
the drop-in `/etc/tor/torrc.d/tor-gateway.conf`, included via `%include` from
`/etc/tor/torrc`. The drop-in contains:

```text
SocksPort 127.0.0.1:9050
DNSPort 127.0.0.1:5353
TransPort 0.0.0.0:9040
UseBridges 1
ClientTransportPlugin webtunnel exec /usr/local/bin/webtunnel-client
Bridge <line 1 from bridges/webtunnel>
Bridge <line 2 from bridges/webtunnel>
```

The script reads all non-empty lines of `bridges/webtunnel`, ignores `#`
comments, drops exact duplicates, and generates one `Bridge` directive per line
in the original order. The script does not check bridge network availability:
that is a separate manual or future health-check procedure. Tor tries the bridges
itself and uses a working one; an unreachable subset of lines must not break
deployment as long as at least one bridge works.

`webtunnel-client` is a static `arm64` binary `v0.0.7` in `bin/`, with SHA256 and
a build script. The deployment script checks SHA256 before installing it to
`/usr/local/bin`. The client version is pinned and not matched per line; if an
incompatible bridge appears, the version is revisited separately. The
`system_tor` AppArmor profile is extended with a local rule:

```text
/usr/local/bin/webtunnel-client Pix,
```

The `v0.0.7` bridge was tested with the `v0.0.7` client; the `v0.0.3` client
also completed bootstrap, but `v0.0.7` ships as the matching version.

### 6. Network and boot order

- `wlan0` is removed from NetworkManager via `unmanaged-devices=interface-name:wlan0`.
- `wpa_supplicant.service` and `wpa_supplicant@wlan0.service` are disabled.
- `wlan0-ip.service` (oneshot) assigns `10.42.0.1/24` and brings the interface up.
- Drop-ins for `hostapd.service`, `dnsmasq.service`, `tor@default.service` set
  `After=wlan0-ip.service`; `tor@default` additionally waits for
  `time-sync.target`.
- `hostapd` uses `driver=nl80211`, `hw_mode=g`, `channel=10`, `country_code=RU`,
  WPA2/CCMP, `ap_isolate=1`.
- `docker.service`, `docker.socket`, `containerd.service` are disabled;
  `net.ipv4.ip_forward=0` is pinned in `/etc/sysctl.d/`.
- IPv6 on `wlan0` is disabled; client IPv6 traffic is additionally dropped in
  nftables.

### 7. Python script

A single script `deploy_tor_gateway.py` with constants at the top:

```python
SSID = "TorGateway"
WIFI_PASSWORD = "CHANGE_ME"
BAND = "2.4"
CHANNEL = 10
COUNTRY = "RU"
AP_IFACE = "wlan0"
UPLINK_IFACE = "end0"  # detected from the IPv4 default route; can be overridden
AP_IP = "10.42.0.1"
AP_CIDR = "10.42.0.0/24"
```

The script:

- requires root, checks OS/architecture/interfaces/AP mode/channel;
- installs missing packages via `apt-get` (except in `--check`/`--dry-run`);
- writes managed files atomically and with markers;
- reads all non-empty lines of the bridge file, validates the format, and
  generates a `Bridge` for each; it does not check bridge network availability;
- does not print bridge lines and fingerprints to logs;
- restarts only affected services;
- supports `--check`, `--dry-run`, `--verify`;
- exits with a clear PASS/FAIL and a non-zero code on error.

### 8. Checks

Levels:

1. Preflight: OS, arch, root, interfaces, `iw list` AP mode, channel 10, `rfkill`,
   time, binary, format of all bridge lines (without availability checks), ports
   in use.
2. Configs: `hostapd -t`, `dnsmasq --test`, `nft -c -f`, `tor --verify-config`.
3. Services: `nftables`, `hostapd`, `dnsmasq`, `tor@default`, `iw dev wlan0 info`,
   address, ports, `Bootstrapped 100%`, `webtunnel-client`.
4. Tor egress: `curl --socks5-hostname 127.0.0.1:9050 https://check.torproject.org/api/ip` → `IsTor: true`; DNS through `10.42.0.1`.
5. Client: DHCP lease, `station dump`, nftables counters, manual checklist from a
   client.
6. Resilience: reboot, re-run, stopping Tor, changing the bridge set.
7. Traffic policy: `tools/simulate-policy.sh` in a disposable network namespace
   checks redirects, all blocks, closed `:9040` from the LAN, and reachable SSH;
   it requires no root and does not touch the host network.

## Risks / Trade-offs

- **Bridges may die or be blocked** → keep multiple lines; checking `101` is a
  separate manual procedure, not part of deployment; Tor tries the bridges
  itself.
- **AppArmor blocks the PT** → local rule and checking
  `journalctl -u tor@default`; temporarily `complain` if needed.
- **`0.0.0.0:9040` is visible in the LAN** → input-drop on the uplink interface
  (`end0`); check with `ss` and nftables.
- **`flush ruleset` in `/etc/nftables.conf` wipes other rules** → the device is
  dedicated, Docker/containerd are disabled; if other nftables consumers appear,
  switch to a separate table/unit.
- **The vendor AIC8800 driver (BSP, not upstream) and firmware may behave
  non-standardly in AP mode** → preflight `iw list`/`iw reg get`, `hostapd -t`,
  a conservative 20 MHz WPA2 config, explicit `iw reg set RU`, power save off,
  checking `dmesg`/`journalctl`; channel 10 itself is allowed in RU, and if there
  are problems test 1/6/11.
- **IPv6 on the uplink is broken, the WebTunnel client may try IPv6 first** →
  the client iterates addresses; on the Pi check the delay and, if needed,
  disable IPv6 for `wlan0` and/or use the IPv4 path.
- **DNS for the bridge name may be blocked** → this will show up in a manual
  check or during bootstrap; if blocked, use another bridge or an `/etc/hosts`
  entry knowing the IP may change.
- **Time is off after a power loss** → wait for `time-sync.target`/chrony, check
  `chronyc tracking`; otherwise TLS WebTunnel will not come up.
- **Some sites return 403 through Tor** → the main criterion is
  `check.torproject.org`; accept any HTTP response, not just `200`.
- **Several bridges may be dead** → deployment does not check availability; Tor
  tries the lines, and if needed a manual health-check and bridge replacement is
  done.

## Migration Plan

1. On a fresh OS run `--check` (including the format of all bridge lines, but
   without checking their availability), then `--dry-run`.
2. Run the main mode: install packages, write configs, install the binary, enable
   the units.
3. Run `--verify`; connect a client and go through the manual checklist.
4. Reboot the Pi and repeat `--verify`.
5. Re-running the script must not change state.

There is no automatic rollback in v1: managed files are overwritten and
`--dry-run` shows changes. To roll back, disable `hostapd`, `dnsmasq`,
`tor@default`, restore `/etc/network/interfaces`/NetworkManager, and remove the
managed drop-in files.

## Open Questions

- Is a separate bridge health-check needed in v2, or is a manual check enough?
- Should `bridges/webtunnel` be committed to the repository, or is it a local
  secret and the file should be in `.gitignore`?
