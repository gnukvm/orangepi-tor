## Why

A reproducible Wi-Fi access point on Orange Pi 4 Pro is needed, through which connected devices get internet only via Tor with one or more WebTunnel bridges. Today the setup is done manually, is not reproducible on a fresh OS, and has no checks, so it is hard to restore and impossible to test confidently.

## What Changes

- Add a Python deployment script that runs locally on the Orange Pi and configures the gateway from scratch.
- Bring up the Wi-Fi AP only in the 2.4 GHz band via `hostapd`: SSID `TorGateway`, WPA2 password `CHANGE_ME`, channel 10, region RU.
- Use the `10.42.0.0/24` subnet, AP address `10.42.0.1`; DHCP and the DNS cache are served by `dnsmasq`.
- Redirect client TCP traffic to Tor `TransPort 0.0.0.0:9040`, DNS to `DNSPort 127.0.0.1:5353`; use `nftables` without NAT/masquerade.
- Block UDP (except DNS), ICMP, and IPv6, as well as client access to the local network `192.168.1.0/24`.
- Bring up stock Debian Tor with WebTunnel through an external `webtunnel-client`; support multiple bridge lines in `bridges/webtunnel`, generating a separate `Bridge` for each.
- Do not check bridge availability at deployment time: the script validates the format and passes all lines to Tor, which picks a working bridge itself.
- Build and ship `webtunnel-client` `v0.0.7` for `arm64` in `bin/` together with SHA256 and a build script.
- Configure systemd start order: address on `wlan0` → `hostapd`/`dnsmasq` → `tor@default`.
- Remove `wlan0` from NetworkManager, disable `wpa_supplicant`, `docker`, `docker.socket`, and `containerd`.
- Add a local AppArmor rule for launching `/usr/local/bin/webtunnel-client`.
- Make the script idempotent: a re-run must not duplicate rules, configs, or units.
- Add `--check` (preflight), `--dry-run` (show changes), and `--verify` (check AP, Tor, DNS, and egress) modes.
- Add checks for configs, services, Tor bootstrap, egress through `SocksPort`, nftables counters, and a manual checklist for a real Wi-Fi client.

## Capabilities

### New Capabilities

- `wifi-tor-gateway`: reproducible deployment of a Wi-Fi AP on Orange Pi 4 Pro, DHCP/DNS, Tor-only egress through one or more WebTunnel bridges, nftables policy, idempotency, and checks.

### Modified Capabilities

None.

## Impact

- New files: Python deployment script, `hostapd`, `dnsmasq`, `nftables`, `torrc` templates, systemd units, AppArmor rule, `bin/webtunnel-client`, build script.
- New dependencies on the Pi: `tor`; `dnsmasq`, `nftables`, `hostapd`, `iw`, `rfkill`, `python3` are already in the image.
- Network changes: `wlan0` stops being managed by NetworkManager, `wpa_supplicant` is disabled; the uplink interface (`end0`, detected from the default route) remains unchanged.
- `docker`, `docker.socket`, and `containerd` are disabled; `net.ipv4.ip_forward=0`.
- Expected client behavior: TCP and DNS work through Tor; ICMP, IPv6, QUIC/UDP, and the local network `192.168.1.0/24` do not work.
- Out of scope: 5 GHz, anonymity/correlation protection, captive portal, NAT, IPv6, automatic rotation, and bridge health-check.
