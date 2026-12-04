# Tor gateway on Orange Pi 4 Pro

This repository provides a reproducible deployment of a 2.4 GHz access point
whose clients reach the internet only through Tor with WebTunnel bridges. The
setup uses no NAT or masquerade: client TCP traffic is redirected to Tor's
`TransPort`, and DNS is handled by `dnsmasq`, which forwards queries to Tor's
`DNSPort`. All other traffic (UDP, ICMP, IPv6, and private or link-local
addresses) is blocked. The deployment script only configures the system. It does
not run as a daemon and plays no part in handling traffic after deployment; the
installed services do all the work at runtime. The result is a ready-to-use
Wi-Fi access point that requires no further setup.

![Orange Pi 4 Pro board](media/image.png)

The script runs locally on the Orange Pi, is idempotent, and targets a fresh
Debian 12 (arm64) image. Tested image:
`Orangepi4pro_1.0.8_debian_bookworm_server_linux6.6.98`.

## Diagram

```text
client
   │  Wi-Fi 2.4 GHz, WPA2
   ▼
wlan0 (hostapd) 10.42.0.1/24
   │
   ├─ DHCP/DNS ── dnsmasq ── 127.0.0.1:5353 (Tor DNSPort)
   │
   └─ TCP ── nftables redirect ── 127.0.0.1:9040 (Tor TransPort)
                                      │
                                      └─ WebTunnel bridge ── uplink ── internet

Uplink is determined by the IPv4 default route (on this image — `end0`),
SSH — 192.168.1.130
```

Key properties:

- `wlan0` is removed from NetworkManager, `wpa_supplicant` is disabled.
- `net.ipv4.ip_forward=0`; if Tor goes down, clients have no direct egress.
- There is no NAT/masquerade, only `redirect` to Tor's local ports.
- IPv6 on `wlan0` is disabled and additionally blocked in nftables.
- Tor is the stock Debian package; bridges are set in `bridges/webtunnel`.
- `webtunnel-client` version `0.0.7` for arm64 ships in `bin/`.

## Requirements

- Orange Pi 4 Pro 4 GB, arm64, Debian 12.
- Ethernet connection to the internet and a working IPv4 default route. The
  uplink interface is detected automatically from the default route (on the
  vendor image it is `end0`; it can be overridden with the `UPLINK_IFACE`
  variable).
- AIC8800 Wi-Fi driver with AP mode support (checked in `--check`).
- Root access (the script is run via `sudo`).
- Synchronized time: without it TLS WebTunnel will not come up. The script waits
  up to 180 seconds for synchronization.

## Quick start

1. Install a fresh Debian 12 (arm64) image on the SBC. The tested image is
   `Orangepi4pro_1.0.8_debian_bookworm_server_linux6.6.98`. To write the image to
   an SD card, [Balena Etcher](https://etcher.balena.io/) is recommended. Connect
   Ethernet with internet access and make sure the time is synchronized.

2. Copy the repository to the SBC. First find the Orange Pi's IP address in the
   router's DHCP client list; the example below uses `192.168.1.130`.

   ```bash
   rsync -av --exclude .git ./ user@192.168.1.130:~/orangepi-tor/
   ```

3. Configure the WebTunnel bridges: put one WebTunnel bridge line per line in
   `bridges/webtunnel`. See `bridges/webtunnel.example` for the format.

4. Set the access point name and password. Edit the constants at the top of
   `deploy_tor_gateway.py`:

   ```python
   SSID = "TorGateway"
   WIFI_PASSWORD = "CHANGE_ME"
   ```

   `SSID` must be 1–32 bytes; `WIFI_PASSWORD` must be 8–63 printable ASCII
   characters. Do not leave `CHANGE_ME`.

5. Check the environment without changing the system:

   ```bash
   cd ~/orangepi-tor
   sudo ./deploy_tor_gateway.py --check
   ```

   On the tested image `--check` is expected to report the missing `tor`
   (other packages will be listed if needed) and exit with a non-zero code.

   **Success:** all checks pass except the expected regulatory-domain `WARN`
   and, on a fresh image, the missing-packages `FAIL`; any other `FAIL` means the
   system is not ready.

6. Look at the change plan:

   ```bash
   sudo ./deploy_tor_gateway.py --dry-run
   ```

   **Success:** the plan lists the expected files and services, bridge lines
   appear as `<redacted>`, no secret is printed, and nothing on the system is
   changed. The command exits 0.

7. Run the deployment:

   ```bash
   sudo ./deploy_tor_gateway.py
   ```

   The script installs packages, writes the configuration, installs
   `/usr/local/bin/webtunnel-client`, enables and starts the services. Secret
   bridge lines are never written to the output.

   **Success:** the script exits 0 and ends with `deployment finished with
   changes` (or `deployment finished; no changes were required` on a re-run);
   `hostapd`, `dnsmasq`, `tor@default`, `nftables`, and `wlan0-ip` are active and
   enabled.

8. Check the result:

   ```bash
   sudo ./deploy_tor_gateway.py --verify
   ```

   `--verify` checks config syntax, service state, the AP, Tor bootstrap, egress
   through SOCKS, DNS through `10.42.0.1`, nftables counters, and file
   permissions, then prints a manual checklist for a client.

   **Success:** `FAIL=0` (the expected `WARN`s are the regulatory domain and a
   missing `aa-status`), and the manual client checklist passes.

## Parameters

Parameters are set as constants at the top of `deploy_tor_gateway.py`:

| Parameter | Default value | Comment |
|---|---|---|
| `SSID` | `TorGateway` | 1–32 bytes |
| `WIFI_PASSWORD` | `CHANGE_ME` | 8–63 printable ASCII characters |
| `BAND` | `2.4` | only 2.4 GHz is supported |
| `CHANNEL` | `10` | 1–13 |
| `COUNTRY` | `RU` | regulatory domain |
| `AP_IFACE` | `wlan0` | Wi-Fi AP (`AP_IFACE` can be overridden) |
| `UPLINK_IFACE` | auto | default-route interface; on this image `end0` |
| `AP_IP` | `10.42.0.1` | gateway address |
| `AP_CIDR` | `10.42.0.0/24` | AP subnet |
| DHCP | `10.42.0.10–10.42.0.200` | 12-hour lease |

After changing parameters, re-run `--check`, `--dry-run`, and the main run.

## Modes

| Mode | What it does | Changes the system |
|---|---|---|
| `--check` | preflight: root, Debian 12/arm64, interfaces, default route, AP mode, rfkill, channel, packages, ports, time, bridge format, binary SHA256 | no |
| `--dry-run` | prints planned files and actions; secrets are redacted | no |
| no flags | install packages, write configs, install the binary, start services | yes |
| `--verify` | verify the deployed gateway and print a manual checklist | no |

All modes finish with a clear `PASS`/`WARN`/`FAIL` and a non-zero code on
error.

## What gets created

Managed files:

- `/etc/hostapd/hostapd.conf` — 2.4 GHz AP, WPA2/CCMP, channel 10, 20 MHz,
  `ap_isolate=1`; permissions `0600 root:root` (contains the Wi-Fi password).
- `/etc/dnsmasq.d/tor-gateway.conf` — DHCP and DNS for `10.42.0.0/24`,
  `no-resolv`, `server=127.0.0.1#5353`.
- `/etc/NetworkManager/conf.d/99-tor-gateway-unmanaged.conf` — `wlan0` and
  `p2p-dev-wlan0` unmanaged.
- `/etc/systemd/system/wlan0-ip.service` — brings `wlan0` up, assigns
  `10.42.0.1/24`, runs `iw reg set RU`, and disables power save.
- `/etc/sysctl.d/99-tor-gateway.conf` — `ip_forward=0`, IPv6 off on `wlan0`.
- `/etc/nftables.d/50-tor-gateway.nft` — table `inet tor_gateway`.
- `/etc/nftables.conf` — `flush ruleset` + include of the managed table.
- `/etc/tor/torrc.d/tor-gateway.conf` — Tor ports, `UseBridges`,
  `ClientTransportPlugin`, and all bridge lines; permissions `0640 root:debian-tor`.
- `/etc/tor/torrc` — idempotently adds
  `%include /etc/tor/torrc.d/tor-gateway.conf`.
- `/etc/apparmor.d/local/system_tor` — rule
  `/usr/local/bin/webtunnel-client Pix,`.
- systemd drop-ins for `hostapd`, `dnsmasq`, `tor@default` — ordering after
  `wlan0-ip.service` and `time-sync.target`; `tor@default` is started through
  `tor.service` (the static template cannot be enabled directly).
- `/usr/local/bin/webtunnel-client` — static arm64 binary `0.0.7`.

The nftables blocks are in the filter chain `prerouting_filter` with priority
`mangle`, that is, before NAT: UDP, ICMP, IPv6, and private addresses are dropped
regardless of conntrack state. The NAT chain `prerouting` (`dstnat`) only
redirects `:53` to dnsmasq and the rest of TCP to TransPort `:9040`. A separate
input chain closes everything except SSH and DHCP on the uplink, DHCP/DNS/TransPort
on `wlan0`, and ICMPv6 link-local/multicast and DHCPv6 on the uplink (needed by
the host itself; IPv6 is not handed out to clients).

`wpa_supplicant`, `wpa_supplicant@wlan0`, `docker`, `docker.socket`, and
`containerd` are disabled; `wpa_supplicant` is additionally masked because it is
activated via D-Bus and without masking NetworkManager can start it again.

## Bridges

`bridges/webtunnel` contains one WebTunnel line per line. Multiple bridges are
supported:

- empty lines and lines starting with `#` are ignored;
- exact duplicates are dropped;
- line order is preserved;
- exactly one `Bridge` directive is generated per line;
- the format is validated: transport `webtunnel`, address and port, 40-hex
  fingerprint, HTTPS URL, `ver=`;
- bridge availability is **not checked** at deployment. Tor tries the bridges
  itself; an unreachable subset of lines must not break deployment as long as at
  least one bridge works.

Bridge lines and fingerprints are not printed to stdout or logs. In `--dry-run`
and diagnostics they are replaced with `<redacted>`. The deployed file is
readable only by root and the `debian-tor` group.

If a bridge dies, replace the line in `bridges/webtunnel`, then repeat:

```bash
sudo ./deploy_tor_gateway.py
sudo ./deploy_tor_gateway.py --verify
```

Manual bridge availability check (not part of deployment): look at the Tor log
and make sure it reached `Bootstrapped 100% (done)`. Do not publish a log with
bridge addresses.

## Manual checklist for a client

1. Connect to Wi-Fi `TorGateway` with the configured WPA2 password.
2. Check that the client received an address in `10.42.0.10–10.42.0.200`, gateway
   and DNS `10.42.0.1`.
3. Open <https://check.torproject.org/> — you should see the Tor success page.
4. Run `ping 8.8.8.8` — ping must fail.
5. Check IPv6, for example <https://test-ipv6.com/> — IPv6 must not work.
6. Open `http://192.168.1.1/` and `http://192.168.1.130/` — both addresses must
   be unreachable.
7. Make sure apps with QUIC/UDP fall back to TCP; UDP traffic is blocked.

### Live test result

Deployment on `192.168.1.130` and verification from a client were successful:

- the test client received an address from the DHCP pool, gateway, and DNS
  `10.42.0.1`;
- `hostapd` logged `associated` and `WPA: pairwise key handshake completed`
  (WPA2/CCMP works);
- client TCP was observed as established connections
  `client → 10.42.0.1:9040` (Tor TransPort), with no direct egress;
- DNS through `10.42.0.1` returned the address of the same Tor exit as
  `curl --socks5-hostname 127.0.0.1:9050`;
- `curl --socks5-hostname 127.0.0.1:9050 https://check.torproject.org/api/ip` →
  `{"IsTor":true, ...}`;
- from a client in the LAN: `192.168.1.130:9040` times out, SSH `22` is open,
  ICMP is dropped.

Resilience:

- **Reboot.** After `sudo reboot` all services (`wlan0-ip`, `nftables`,
  `hostapd`, `dnsmasq`, `tor@default`) come up automatically; `wlan0` is in AP
  mode, Tor bootstraps, `--verify` gives `PASS=81 WARN=2 FAIL=0`.
- **Idempotency.** Re-running without changes ends with
  `deployment finished; no changes were required`.
- **Changing the bridge set.** 4 → 2 lines yield 2 `Bridge` directives; going
  back to 4 yields 4 again; no duplicates, Tor restarts and bootstraps.
- **Fail-closed.** With `systemctl stop tor@default` the client's resources
  become unreachable (there is no direct egress); after `start` they are
  available again.

Things that are not errors:

- The Tor log may contain `Invalid hostname [scrubbed]` lines — a client
  (usually Android) requests an unparseable name, and Tor rejects the request.
  This does not create a direct egress.
- `iw dev wlan0 station dump` on AIC8800 is empty: the driver does not provide
  station statistics. Look at association and handshake in
  `journalctl -u hostapd`.
- `ping` to the Pi from the LAN does not respond: the input policy allows only
  SSH and DHCP from the uplink, and ICMP is dropped deliberately. Check liveness
  via SSH.

## Verification and diagnostics

```bash
sudo ./deploy_tor_gateway.py --verify
sudo systemctl status hostapd dnsmasq tor@default nftables wlan0-ip
sudo journalctl -u tor@default -b --no-pager
sudo nft list table inet tor_gateway
sudo nft list counters table inet tor_gateway
sudo iw dev wlan0 info
sudo ss -lntup
```

Expected ports:

- `53/udp,tcp` — `dnsmasq` on `10.42.0.1`;
- `67/udp` — `dnsmasq`;
- `5353/udp` — Tor DNSPort on loopback;
- `9050/tcp` — Tor SocksPort on loopback;
- `9040/tcp` — Tor TransPort on `0.0.0.0`, but input from the uplink interface
  (`end0`) is explicitly dropped.

The traffic policy can be checked without a Pi and without root — in a disposable
network namespace with a fake AP client and LAN peer:

```bash
tools/simulate-policy.sh                     # deployed /etc/nftables.d/50-tor-gateway.nft
tools/simulate-policy.sh /path/to/rules.nft  # specific file
```

The script checks the TCP redirect to TransPort, the DNS redirect, dropping of
UDP/ICMP/IPv6/private addresses, unreachability of `:9040` from the LAN, and SSH
availability, then prints `SUMMARY PASS`. The real interface and host rules are
not touched.

Common problems:

- **`hostapd` does not start, AIC8800.** Check `iw list` (AP mode), `dmesg`,
  `journalctl -u hostapd`. The script uses conservative 20 MHz, WPA2/CCMP,
  `ieee80211d=1`, `iw reg set RU`, and power save off. If there are problems,
  try channels 1/6/11.
- **Tor does not reach 100%.** Check time (`chronyc tracking`), the Tor log,
  availability of at least one bridge, and AppArmor. Do not publish bridge lines.
- **AppArmor blocks the PT.** Check
  `journalctl -u tor@default | grep -i apparmor`; the local rule must be in
  `/etc/apparmor.d/local/system_tor`, and the profile reloaded.
- **No DNS.** Check `systemctl status dnsmasq`, `ss -lunp | grep :53`,
  `nft list counters table inet tor_gateway` (the `dns_redirect` counter), then
  `dig @10.42.0.1 check.torproject.org` (if `dnsutils` is installed).
- **No DHCP.** Check `journalctl -u dnsmasq`, the file
  `/var/lib/misc/dnsmasq.leases`, `iw dev wlan0 station dump`.
- **Client goes direct.** Make sure `net.ipv4.ip_forward=0`, there is no
  `masquerade`/`snat` in nftables, and `tor@default` is active. Stop Tor and check
  that the client's internet goes away.

## Rollback

There is no automatic rollback in v1. To return the system to its original
state:

```bash
sudo systemctl disable --now hostapd dnsmasq tor@default nftables wlan0-ip
sudo systemctl unmask wpa_supplicant.service wpa_supplicant@wlan0.service
sudo systemctl enable --now wpa_supplicant.service NetworkManager.service
sudo rm -f /etc/hostapd/hostapd.conf \
           /etc/dnsmasq.d/tor-gateway.conf \
           /etc/NetworkManager/conf.d/99-tor-gateway-unmanaged.conf \
           /etc/systemd/system/wlan0-ip.service \
           /etc/sysctl.d/99-tor-gateway.conf \
           /etc/nftables.d/50-tor-gateway.nft \
           /etc/tor/torrc.d/tor-gateway.conf \
           /usr/local/bin/webtunnel-client
sudo rm -rf /etc/systemd/system/hostapd.service.d \
            /etc/systemd/system/dnsmasq.service.d \
            /etc/systemd/system/tor@default.service.d
sudo systemctl daemon-reload
sudo systemctl reload NetworkManager
```

`wpa_supplicant.service`, `docker.service`, `docker.socket`, and
`containerd.service` are masked (not just disabled), otherwise D-Bus can activate
`wpa_supplicant` at NetworkManager's request. To restore them, unmask them as
shown above.

If needed, restore `/etc/nftables.conf`, `/etc/tor/torrc`, and
`/etc/apparmor.d/local/system_tor` from a backup. After rollback, `wlan0` can be
managed by NetworkManager again.

## Building webtunnel-client

The ready arm64 binary and SHA256 are in `bin/`. To rebuild:

```bash
./tools/build-webtunnel.sh
```

The script requires Go >= 1.18, builds `linux/arm64` with `CGO_ENABLED=0`, and
overwrites `bin/webtunnel-client` and `bin/webtunnel-client.sha256`. The version
is pinned: `VERSION=0.0.7`. To build from a local checkout:

```bash
WEBTUNNEL_SRC=/path/to/webtunnel ./tools/build-webtunnel.sh
```

## Limitations
- Only 2.4 GHz; 5 GHz, scan-based channel selection, and bridge rotation are not
  supported.
- No captive portal, client authorization, or traffic correlation protection.
- No NAT/masquerade and no IPv6 for clients.
- No automatic bridge health-check: unreachable lines stay in the configuration
  and Tor retries them on its own.
- Verifying the client path requires a physical client; `--verify` automates only
  the server side.
- **The regulatory domain may stay `00`.** The vendor kernel
  `6.6.98-sun60iw2` is built with `CONFIG_CFG80211_REQUIRE_SIGNED_REGDB=y` and
  `CONFIG_SYSTEM_TRUSTED_KEYS=""`, so `cfg80211` rejects the signed database
  (`loaded regulatory.db is malformed or signature is missing/invalid`) and uses
  the built-in world domain. `iw reg set RU` does not apply on such a kernel; in
  `--check`/`--verify` this is a `WARN`, not a `FAIL`. For the task "2.4 GHz AP,
  channel 10, 20 MHz" nothing is lost: the world domain allows 2402–2472 MHz at
  20 dBm, and `hostapd` still transmits the country IE `RU`. A full fix requires
  rebuilding the kernel and is risky for AIC8800, so it is not done.

## Secrets

`bridges/webtunnel` is a secret. The file is added to `.gitignore` and removed
from the git index (`git rm --cached bridges/webtunnel`) so that bridge URLs and
fingerprints do not get into the public repository. The local copy is kept and is
needed for deployment. Do not publish bridge URLs and fingerprints in issues or
logs; use a separate private channel to share them.

Check before committing:

```bash
git status --short          # bridges/webtunnel must not appear
git diff --cached | grep -iE "webtunnel|[0-9a-f]{40}" || echo "no bridge secrets staged"
```

## License

This project is licensed under the MIT License; see [LICENSE](LICENSE).

The prebuilt `bin/webtunnel-client` binary is built from the Tor Project's
WebTunnel pluggable transport (MIT, Copyright 2022 The Tor Project) and
statically links `goptlib` (CC0 1.0). See
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for details.
