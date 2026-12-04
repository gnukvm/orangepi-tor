## 1. Build Artifacts

- [x] 1.1 Create `tools/build-webtunnel.sh` with `VERSION=0.0.7`, `GOOS=linux`, `GOARCH=arm64`, `CGO_ENABLED=0`, and a static build of `./main/client`
- [x] 1.2 Build `bin/webtunnel-client` for `arm64`, check with `file`, and write `bin/webtunnel-client.sha256`
- [x] 1.3 Add a Go version check and download of the pinned module `webtunnel@v0.0.7` to the build script
- [x] 1.4 Verify that the binary runs on the Pi and does not require Go or network access on the device itself

## 2. Python Script Skeleton

- [x] 2.1 Create `deploy_tor_gateway.py` with the constants `SSID`, `WIFI_PASSWORD`, `BAND`, `CHANNEL`, `COUNTRY`, `AP_IFACE`, `UPLINK_IFACE`, `AP_IP`, `AP_CIDR`
- [x] 2.2 Add CLI modes `--check`, `--dry-run`, `--verify` and a common exit code
- [x] 2.3 Add checks for root, Debian 12, `arm64`, the presence of `wlan0`, the uplink interface (from the default route, on this image `end0`), and the default route
- [x] 2.4 Add preflight `iw list` for AP mode support, `rfkill`, channel 10 validity for RU, and availability of ports 53/67/9040/5353/9050
- [x] 2.5 Add checking and installation of missing packages `tor`, `dnsmasq`, `nftables` via `apt-get` with `DEBIAN_FRONTEND=noninteractive`
- [x] 2.6 Add time checking via `chronyc tracking`/`timedatectl` and waiting for synchronization before starting Tor
- [x] 2.7 Add parsing and validation of all non-empty lines of `bridges/webtunnel`: transport, 40-hex fingerprint, HTTPS URL, `ver=`, at least one line; ignore comments and exact duplicates, do not check network availability
- [x] 2.8 Add SHA256 checking of `bin/webtunnel-client` and prohibit printing bridge lines to stdout/logs
- [x] 2.9 Implement atomic file writing with markers and idempotent updates of managed blocks

## 3. Host and Network Configuration

- [x] 3.1 Generate `/etc/hostapd/hostapd.conf`: `driver=nl80211`, `hw_mode=g`, `channel=10`, `country_code=RU`, WPA2/CCMP, `ap_isolate=1`
- [x] 3.2 Generate `/etc/dnsmasq.d/tor-gateway.conf`: DHCP `10.42.0.10–200`, gateway/DNS `10.42.0.1`, `no-resolv`, `server=127.0.0.1#5353`
- [x] 3.3 Create `/etc/NetworkManager/conf.d/99-tor-gateway-unmanaged.conf` with `unmanaged-devices=interface-name:wlan0`
- [x] 3.4 Create `wlan0-ip.service` for `ip link set wlan0 up` and `ip addr replace 10.42.0.1/24 dev wlan0`
- [x] 3.5 Create `/etc/sysctl.d/99-tor-gateway.conf`: `net.ipv4.ip_forward=0`, `net.ipv6.conf.wlan0.disable_ipv6=1`
- [x] 3.6 Disable `wpa_supplicant`, `wpa_supplicant@wlan0`, `docker`, `docker.socket`, `containerd`
- [x] 3.7 Add drop-ins for `hostapd`, `dnsmasq`, `tor@default` with ordering after `wlan0-ip.service` and `time-sync.target`
- [x] 3.8 Add a conservative AIC8800 profile: 20 MHz, `ieee80211n=1`, `ieee80211d=1`, `iw reg set RU`, `iw dev wlan0 set power_save off`; check `dmesg` for firmware errors

## 4. nftables Policy

- [x] 4.1 Create `/etc/nftables.d/50-tor-gateway.nft` with the table `inet tor_gateway`
- [x] 4.2 Add `prerouting_filter` (filter, priority `mangle`): DHCP allow, DNS 53 allow, private/link-local/multicast drop, TCP allow, the rest of UDP/ICMP/IPv6 drop
- [x] 4.3 Add the NAT chain `prerouting` (`dstnat`) with only DNS redirects to `:53` and TCP to `:9040`
- [x] 4.4 Add an `input` policy drop allowing loopback, established/related, SSH from the uplink interface (`end0`), DHCP, and DNS
- [x] 4.5 Add a `forward` policy drop as a safety net in case of an accidental `ip_forward=1`
- [x] 4.6 Add `counter` to DNS redirect, TCP redirect, UDP drop, ICMP drop, IPv6 drop, and private drop
- [x] 4.7 Update `/etc/nftables.conf` to `flush ruleset` + `include "/etc/nftables.d/*.nft"` and enable `nftables.service`
- [x] 4.8 Verify `nft -c -f /etc/nftables.conf` and the absence of NAT/masquerade in the ruleset (rc=0; `masquerade` appears only in a comment)

## 5. Tor and WebTunnel Bridges

- [x] 5.1 Install `bin/webtunnel-client` to `/usr/local/bin/webtunnel-client`, set `0755`, and verify SHA256
- [x] 5.2 Create `/etc/tor/torrc.d/tor-gateway.conf` with `SocksPort 127.0.0.1:9050`, `DNSPort 127.0.0.1:5353`, `TransPort 0.0.0.0:9040`
- [x] 5.3 Add to the Tor drop-in `UseBridges 1`, `ClientTransportPlugin webtunnel exec /usr/local/bin/webtunnel-client`, and one `Bridge` directive per non-empty line of `bridges/webtunnel`, preserving order
- [x] 5.4 Idempotently add `%include /etc/tor/torrc.d/tor-gateway.conf` to `/etc/tor/torrc`
- [x] 5.5 Set permissions `0640 root:debian-tor` on the file with bridge lines
- [x] 5.6 Add `/usr/local/bin/webtunnel-client Pix,` to `/etc/apparmor.d/local/system_tor` and reload the profile
- [x] 5.7 Enable and start `hostapd`, `dnsmasq`, `tor@default`, `nftables`, `wlan0-ip.service` (all active, enabled)
- [x] 5.8 Verify `tor --verify-config` and `Bootstrapped 100%` in the log (Tor 0.4.9.11, `Bootstrapped 100% (done)`)
- [x] 5.9 Verify that N non-empty lines yield N `Bridge` directives in torrc; do not check bridge availability at this step (4 lines → 4 unique directives)

## 6. Verification and Acceptance

- [x] 6.1 Implement `--verify` to check the syntax of `hostapd`, `dnsmasq`, `nftables`, `tor`
- [x] 6.2 Check `systemctl is-active`, `iw dev wlan0 info`, `ip -4 addr show wlan0`, `ss -lunpt`
- [x] 6.3 Check `curl --socks5-hostname 127.0.0.1:9050 https://check.torproject.org/api/ip` for `"IsTor": true`
- [x] 6.4 Check DNS through `10.42.0.1`, the presence of `webtunnel-client`, nftables counters, and the DHCP lease
- [x] 6.5 Add a manual checklist for a client: connecting to `TorGateway`, IP/gateway/DNS, `check.torproject.org`, unavailability of ping/IPv6/local network
- [x] 6.6 Verify scenarios: stopping Tor gives no direct egress; UDP/QUIC, ICMP, and IPv6 are blocked; `192.168.1.0/24` is unreachable
  - Verified: `tools/simulate-policy.sh` (all blocks and redirects), `192.168.1.130:9040` times out from the LAN, ICMP to the Pi is dropped, `ip_forward=0`, no NAT. On a live client: with `systemctl stop tor@default` the resource becomes unreachable (no direct egress), after `start` it is available again. Fail-closed confirmed.
- [x] 6.6a Verify the policy without root via `tools/simulate-policy.sh` (redirects, blocks, `:9040` from the LAN, SSH)
- [x] 6.7 Verify reboot, re-running the script, and changing the set of bridge lines without duplicate rules and `Bridge` directives
  - Reboot — verified: after `sudo reboot` all services (`wlan0-ip`, `nftables`, `hostapd`, `dnsmasq`, `tor@default`) came up on their own, `wlan0` is in AP mode (channel 10/20 MHz), Tor `Bootstrapped 100%`, `IsTor=true`; `--verify` after reboot → `PASS=81 WARN=2 FAIL=0`. Managed blocks (`torrc`, AppArmor) are present exactly once.
  - Re-run — verified: `deployment finished; no changes were required`, all services already active.
  - Bridge change — verified: 4 lines → 4 directives; trimming to 2 → `Bridge` = 2, Tor restarted and bootstrapped to 100%; re-run → `no changes were required`; back to 4 → `Bridge` = 4, bootstrap 100% again.
- [x] 6.8 Run `--verify` on the Pi `192.168.1.130` and record the results in the README
  - `sudo ./deploy_tor_gateway.py --verify` → `PASS=81 WARN=2 FAIL=0`. WARN: regulatory domain (explained in the README) and `aa-status` missing. Results recorded in the README, section "Live test result".
- [x] 6.9 Run the AIC8800 AP smoke test: `hostapd` active, `iw dev wlan0 info` type AP, client associates, `station dump`, DHCP lease; on failure check 20 MHz and channels 1/6/11
  - Verified: `hostapd` active, `type AP`, SSID `TorGateway`, channel 10 / 20 MHz; `hostapd` log shows `associated` + `WPA: pairwise key handshake completed` for test clients; DHCP lease issued; `iw station dump` on AIC8800 is empty — the driver does not provide station statistics, which does not affect AP operation.

## 7. Documentation and Cleanup

- [x] 7.1 Add a README with quick start, parameters, `--check`/`--dry-run`/`--verify` modes, and a manual checklist
- [x] 7.2 Describe rollback: disabling services, removing managed drop-in files, returning `wlan0` to NetworkManager
- [x] 7.3 Add a warning that `bridges/webtunnel` is a secret and must not end up in a public repository
- [x] 7.4 Verify `openspec validate tor-gateway` and the absence of uncommitted secrets in the diff
  - `openspec validate tor-gateway` — valid. Found and fixed: `bridges/webtunnel` remained in the git index while the `.gitignore` rule was commented out; the file was removed from the index (`git rm --cached`), the rule was enabled, and the local copy was kept. `WIFI_PASSWORD` in the README/script is a documented default value, not a bridge secret.
- [x] 7.5 Describe support for multiple bridges in the README: line order, absence of a health-check at deployment, and manual replacement of dead bridges
