# wifi-tor-gateway Specification

## Purpose
TBD - created by archiving change tor-gateway. Update Purpose after archive.
## Requirements
### Requirement: Reproducible deployment

The deployment script SHALL run locally on the Orange Pi and configure the gateway from a fresh Debian 12 image. The script MUST be idempotent: a second run MUST NOT duplicate nftables rules, systemd units, configuration blocks, or service instances.

#### Scenario: Fresh image deployment

- **WHEN** the script runs as root on a supported fresh image with network access
- **THEN** it installs missing packages, writes managed configuration, installs the WebTunnel client, enables the required services, and exits successfully

#### Scenario: Repeated deployment

- **WHEN** the script runs a second time with the same parameters
- **THEN** it reports no unintended changes and leaves a single instance of each nftables table, torrc include, hostapd config, dnsmasq config, and systemd unit

### Requirement: Wi-Fi access point

The system SHALL provide a 2.4 GHz WPA2 access point on `wlan0` with configurable SSID, password, and channel. The defaults MUST be SSID `TorGateway`, password `CHANGE_ME`, channel 10, country `RU`.

#### Scenario: AP starts with defaults

- **WHEN** `hostapd` starts with the generated configuration
- **THEN** `iw dev wlan0 info` reports type `AP`, channel 10, and SSID `TorGateway`, and a client can associate using the configured WPA2 password

#### Scenario: Invalid parameters are rejected

- **WHEN** the configured channel is outside 1–13, the password is shorter than 8 characters, or the SSID is empty
- **THEN** `--check` exits non-zero before changing the system

### Requirement: DHCP and DNS through Tor

`dnsmasq` SHALL provide DHCP and DNS for the AP subnet `10.42.0.0/24`, with AP address `10.42.0.1`. DNS queries MUST be forwarded to Tor `DNSPort 127.0.0.1:5353`; `dnsmasq` MUST NOT use upstream resolvers from `/etc/resolv.conf`. nftables SHALL redirect client DNS on UDP/TCP port 53 to `10.42.0.1:53`.

#### Scenario: Client receives a lease

- **WHEN** a client associates with the AP and requests DHCP
- **THEN** it receives an address in `10.42.0.10–10.42.0.200`, gateway `10.42.0.1`, and DNS server `10.42.0.1`

#### Scenario: DNS is resolved through Tor

- **WHEN** a client queries `10.42.0.1` or an external resolver such as `8.8.8.8` on port 53
- **THEN** the query is handled by `dnsmasq` and forwarded to Tor `DNSPort`, and no query is sent to an upstream DNS server outside Tor

### Requirement: Tor-only TCP egress

nftables SHALL redirect client TCP traffic to Tor `TransPort 0.0.0.0:9040`. The system MUST NOT configure NAT or masquerade for client traffic, and `net.ipv4.ip_forward` MUST be `0`.

#### Scenario: TCP reaches the internet through Tor

- **WHEN** an AP client opens `https://check.torproject.org/api/ip`
- **THEN** the response contains `"IsTor": true`

#### Scenario: Tor outage does not create a direct path

- **WHEN** `tor@default` is stopped while the AP and nftables remain active
- **THEN** client TCP connections do not reach the internet directly

### Requirement: Restricted traffic classes

The gateway SHALL block, for AP clients, UDP other than DNS and DHCP, ICMP, all IPv6, and destinations in private or link-local ranges including `192.168.1.0/24`.

#### Scenario: ICMP is blocked

- **WHEN** an AP client runs `ping 8.8.8.8`
- **THEN** the ping fails

#### Scenario: IPv6 is blocked

- **WHEN** an AP client tries to reach an IPv6 destination
- **THEN** the connection fails

#### Scenario: Local LAN is unreachable

- **WHEN** an AP client tries to reach `192.168.1.1` or `192.168.1.130`
- **THEN** the connection is dropped

#### Scenario: QUIC and other UDP are blocked

- **WHEN** an AP client sends UDP other than DNS or DHCP
- **THEN** the packet is dropped and the client falls back to TCP where supported

### Requirement: WebTunnel bridges

Tor SHALL use one or more WebTunnel bridges through `/usr/local/bin/webtunnel-client`. The deployment MUST install the `arm64` client version `0.0.7`, verify its SHA256, read all non-empty bridge lines from `bridges/webtunnel`, render one `Bridge` directive per line in the original order, and allow the client in the local AppArmor profile for `system_tor`. The deployment MUST NOT require every configured bridge to be reachable at deployment time.

#### Scenario: Multiple bridge lines are rendered

- **WHEN** `bridges/webtunnel` contains multiple non-empty bridge lines
- **THEN** the generated Tor configuration contains one `Bridge` directive per line in the same order

#### Scenario: Tor bootstraps through WebTunnel

- **WHEN** `tor@default` starts with at least one working bridge line
- **THEN** the journal contains `Bootstrapped 100% (done)` and a `webtunnel-client` process is running

#### Scenario: Unreachable bridge does not block deployment

- **WHEN** one or more configured bridge lines are unreachable but at least one works
- **THEN** deployment succeeds and Tor bootstraps through a working bridge

#### Scenario: Deployment does not probe bridge availability

- **WHEN** the script runs in normal deployment mode
- **THEN** it validates bridge line format but does not open test connections to bridge endpoints

#### Scenario: Malformed bridge line fails preflight

- **WHEN** `bridges/webtunnel` contains a line that is not a valid WebTunnel bridge line
- **THEN** `--check` exits non-zero before Tor is restarted

#### Scenario: AppArmor allows the pluggable transport

- **WHEN** the `system_tor` AppArmor profile is enforcing
- **THEN** Tor can execute `/usr/local/bin/webtunnel-client` without a permission denial

### Requirement: Host integration and boot ordering

The system SHALL mark `wlan0` as unmanaged by NetworkManager, disable `wpa_supplicant`, `docker`, `docker.socket`, and `containerd`, set `net.ipv4.ip_forward=0`, and order the boot sequence so that the `wlan0` address is assigned before `hostapd`, `dnsmasq`, and `tor@default` start.

#### Scenario: Reboot recovers the gateway

- **WHEN** the Orange Pi reboots
- **THEN** the AP, DHCP, DNS, Tor bootstrap, and client egress recover without manual intervention

#### Scenario: NetworkManager does not manage wlan0

- **WHEN** NetworkManager is running
- **THEN** `wlan0` is reported as unmanaged and no `wpa_supplicant` process owns it

#### Scenario: Docker cannot re-enable forwarding

- **WHEN** the system has booted with the generated configuration
- **THEN** `docker`, `docker.socket`, and `containerd` are inactive and `net.ipv4.ip_forward` is `0`

### Requirement: Verification modes

The script SHALL provide `--check`, `--dry-run`, and `--verify`. `--check` MUST NOT modify the system. `--verify` MUST check configuration syntax, service state, AP state, Tor bootstrap, Tor egress, nftables counters, and print a manual client checklist.

#### Scenario: Preflight reports missing dependencies

- **WHEN** `--check` runs on a fresh image before packages are installed
- **THEN** it reports the missing packages and interfaces and exits non-zero without modifying the system

#### Scenario: Verification succeeds

- **WHEN** the AP, dnsmasq, nftables, and Tor egress are healthy
- **THEN** `--verify` exits `0` and prints PASS for each automated check

#### Scenario: Verification identifies the failed layer

- **WHEN** no configured bridge is reachable or Tor has not reached `Bootstrapped 100%`
- **THEN** `--verify` exits non-zero and reports the failing layer as bridge or Tor

### Requirement: Bridge secret handling

The deployment script MUST NOT print WebTunnel bridge URLs or fingerprints to stdout or logs. The deployed Tor configuration containing all bridge lines MUST be readable only by root and the Tor service user.

#### Scenario: Bridge details are redacted

- **WHEN** `--dry-run` or `--verify` prints configuration or diagnostic output
- **THEN** bridge URLs and fingerprints are replaced with redacted placeholders

