# Device Security Analysis - Implementation Plan

## Overview

Add device security testing capabilities: DNS leak detection, protocol security
analysis, device profiling, and mobile device monitoring. The existing capture
layer already provides MAC addresses and raw payload bytes (TCP/UDP) - we parse
application-layer protocols from that.

### Mobile / Wireless Monitoring Approach

True 802.11 monitor mode on Windows is unreliable and hardware-dependent.
The practical approaches that work with the existing pcap capture are:

1. **Windows Mobile Hotspot** - built into Windows 10/11. Turn on
   Settings > Network > Mobile hotspot, connect phone to it, then set NSM's
   capture device to the hotspot interface (usually "Local Area Connection* N").
   Zero extra hardware needed.
2. **Network tap** - the physical tap setup already planned.
3. **Managed switch port mirroring** - if available.

NSM already works with any of these - just select the right interface with
`nsm run -d <interface>` or set `device` in config.toml. No code changes
needed for capture. The value is in the new analysis modules below.

---

## Phase A: Config + Schema + Models

**Files:** `src/config.rs`, `src/storage/schema.rs`, `src/storage/models.rs`

Add `[device_security]` config section:

```toml
[device_security]
dns_analysis = true
device_profiling = true
protocol_analysis = true
# Expected local DNS servers - queries to other servers flagged as DNS leaks
local_dns_servers = []
# MAC addresses to monitor (empty = all devices)
monitored_devices = []
# Known internal network ranges (for internal vs external classification)
internal_networks = ["192.168.0.0/16", "10.0.0.0/8", "172.16.0.0/12"]
```

Bump schema version to 2. Add three new tables:

**`dns_queries`** - every DNS query observed
- id, timestamp, device_mac, device_ip, query_name, query_type (A/AAAA/MX/etc),
  response_ips (JSON array), response_code (NOERROR/NXDOMAIN/etc),
  dns_server_ip, is_plaintext (bool), is_external_dns (bool), flags (JSON)

**`devices`** - tracked network devices
- mac_address (PK), last_ipv4, last_ipv6, hostname, vendor (OUI),
  first_seen, last_seen, total_packets, total_bytes, dns_query_count,
  alert_count, notes (user-editable)

**`protocol_events`** - insecure protocol detections
- id, timestamp, device_mac, device_ip, dst_ip, dst_port, protocol,
  event_type (plaintext_http/insecure_ftp/old_tls/etc), detail (JSON),
  severity

Indexes on timestamp, device_mac, query_name, event_type.

---

## Phase B: DNS Analyzer Module

**New file:** `src/detection/dns.rs`

Parse DNS packets from `payload_data` when dst_port or src_port == 53.
DNS wire format is straightforward binary - parse it directly (no new
dependency needed, DNS packets are simple: header + question + answer sections).

**DnsAnalyzer struct:**
- Tracks: queries waiting for responses (HashMap by transaction ID)
- `process_packet(&mut self, pkt: &ParsedPacket) -> Vec<DnsEvent>`

**DnsEvent types:**
1. **DnsQuery** - every query observed (stored in dns_queries table)
2. **PlaintextDnsLeak** - any DNS on port 53 UDP/TCP (modern devices should
   use DoH port 443 or DoT port 853). Alert: severity Medium.
3. **ExternalDnsServer** - query going to a server not in `local_dns_servers`
   config. Alert: severity Low.
4. **SuspiciousDomain** - high Shannon entropy in domain name (possible
   DGA/C2 communication). Alert: severity High.
5. **DnsTunneling** - abnormally long subdomain labels (>50 chars) or
   unusually high query frequency to same base domain. Alert: severity High.
6. **NxdomainStorm** - many NXDOMAIN responses to a single device in short
   window (possible malware probing). Alert: severity Medium.

**DNS parsing approach** (from raw bytes, no library needed):
- Bytes 0-1: Transaction ID
- Bytes 2-3: Flags (QR bit, opcode, response code)
- Bytes 4-5: Question count
- Bytes 6-7: Answer count
- Questions section: name (label-encoded), qtype (2 bytes), qclass (2 bytes)
- Answers section: name, type, class, TTL, rdata length, rdata

We only need to parse question names and response A/AAAA records. Label
encoding is: length byte + that many ASCII bytes, repeated, terminated by 0x00.

---

## Phase C: Device Profiler Module

**New file:** `src/detection/device_profiler.rs`

Track every device seen on the network by MAC address.

**DeviceProfiler struct:**
- In-memory: `HashMap<String, DeviceProfile>` keyed by MAC address
- `process_packet(&mut self, pkt: &ParsedPacket) -> Option<DeviceEvent>`
- Periodic flush to database (every 30 seconds, piggyback on cleanup interval)

**DeviceProfile (in-memory):**
- mac_address, current IPs (v4/v6), hostname (discovered via DNS/mDNS)
- total_packets, total_bytes (since last flush)
- first_seen, last_seen
- unique_destinations: HashSet of dst_ip
- protocols_used: HashSet of (protocol, port)

**Device events:**
1. **NewDevice** - first time a MAC is seen. Alert: severity Info.
2. **DeviceIpChange** - device changed IP address. Alert: severity Low.
3. **HostnameDiscovered** - hostname learned from mDNS (.local) query or
   DNS PTR response.

**OUI vendor lookup:**
- Embed a small HashMap of common OUI prefixes (first 3 bytes of MAC)
  to manufacturer names (Apple, Samsung, Intel, etc). ~200 entries covers
  the vast majority of consumer devices.
- Stored as a const array compiled into the binary.

**Storage events:**
- `StorageEvent::UpsertDevice(DeviceRecord)` - insert or update device row
- Sent during periodic flush

---

## Phase D: Protocol Security Analyzer

**New file:** `src/detection/protocol_analyzer.rs`

Inspect TCP/UDP payload bytes to identify insecure protocols.

**ProtocolAnalyzer struct:**
- Stateless - each packet analyzed independently
- `process_packet(&mut self, pkt: &ParsedPacket) -> Vec<ProtocolEvent>`
- Cooldown tracking per (device_mac, event_type) to avoid alert spam

**Detections:**

| Check | How | Severity |
|-------|-----|----------|
| Plaintext HTTP | TCP payload starts with `GET `, `POST `, `PUT `, `DELETE `, `HEAD `, `HTTP/1` | Medium |
| FTP cleartext | TCP port 21, payload starts with `USER ` or `220 ` | High |
| Telnet | TCP port 23, any payload | High |
| SMTP unencrypted | TCP port 25, payload contains `EHLO`/`HELO` | Medium |
| POP3 cleartext | TCP port 110 | Medium |
| IMAP cleartext | TCP port 143 | Medium |
| Old TLS version | TCP payload starts with TLS record (0x16 0x03 0x01 for TLS 1.0, 0x16 0x03 0x02 for TLS 1.1) | Low |
| TLS SNI extraction | Parse ClientHello to extract SNI hostname (logged, not alerted) | - |

**TLS ClientHello parsing** (from payload bytes):
- Byte 0: Content type 0x16 (Handshake)
- Bytes 1-2: TLS version
- Bytes 3-4: Record length
- Byte 5: Handshake type 0x01 (ClientHello)
- Walk extensions to find SNI extension (type 0x0000)
- Extract hostname from SNI

This is stored in `protocol_events` table and associated with the device.

---

## Phase E: Wire Into Detection Engine

**File:** `src/detection/mod.rs`

Add the three new analyzers to `spawn_detection_task()` following the
existing pattern (port scan detector instantiation + packet processing loop).

```
// Instantiation (before the loop)
let mut dns_analyzer = if device_security_config.dns_analysis { Some(DnsAnalyzer::new(...)) } else { None };
let mut device_profiler = if device_security_config.device_profiling { Some(DeviceProfiler::new()) } else { None };
let mut protocol_analyzer = if device_security_config.protocol_analysis { Some(ProtocolAnalyzer::new()) } else { None };

// In packet processing (inside Ok(pkt) arm)
if let Some(ref mut dns) = dns_analyzer { ... }
if let Some(ref mut profiler) = device_profiler { ... }
if let Some(ref mut proto) = protocol_analyzer { ... }

// In cleanup interval
if let Some(ref mut profiler) = device_profiler { profiler.flush(...) }
```

New `AlertSource` variant: `DeviceSecurity`

New `StorageEvent` variants:
- `WriteDnsQuery(DnsQueryRecord)`
- `UpsertDevice(DeviceRecord)`
- `WriteProtocolEvent(ProtocolEventRecord)`

Storage writer handles these in its batch processing loop.

---

## Phase F: New API Endpoints + Dashboard Data

**Files:** `src/web/handlers.rs`, `src/web/routes.rs`, `src/storage/queries.rs`

New endpoints:

| Method | Path | Description |
|--------|------|-------------|
| GET | `/api/v1/devices` | List all devices with stats |
| GET | `/api/v1/devices/{mac}` | Single device detail |
| GET | `/api/v1/devices/{mac}/activity` | Device connections + DNS + protocol events |
| GET | `/api/v1/dns/queries` | DNS query log (filterable by device, domain, time) |
| GET | `/api/v1/dns/leaks` | Plaintext DNS detections only |
| GET | `/api/v1/dns/summary` | DNS stats: top queried domains, top devices, leak count |
| GET | `/api/v1/security/protocols` | Insecure protocol detections |
| GET | `/api/v1/security/summary` | Overall device security posture summary |

Query functions in `queries.rs`:
- `get_devices(conn, sort_by, limit)` - list with sorting
- `get_device_by_mac(conn, mac)` - single device
- `get_dns_queries(conn, device_mac, domain, since, until, plaintext_only, page, per_page)`
- `get_dns_summary(conn, since, until)` - top domains, leak counts
- `get_protocol_events(conn, device_mac, event_type, since, until, page, per_page)`
- `get_security_summary(conn, since, until)` - counts by type, affected devices

---

## Phase G: Config + Documentation

**File:** `config.toml`

Add the `[device_security]` section with sensible defaults and comments
explaining mobile hotspot setup.

---

## File Change Summary

| File | Change |
|------|--------|
| `src/config.rs` | Add `DeviceSecurityConfig` struct |
| `src/storage/schema.rs` | 3 new tables, bump to v2 |
| `src/storage/models.rs` | `DnsQueryRecord`, `DeviceRecord`, `ProtocolEventRecord` |
| `src/storage/queries.rs` | 6+ new query functions |
| `src/storage/mod.rs` | 3 new `StorageEvent` variants in writer |
| `src/detection/dns.rs` | **NEW** - DNS parser + analyzer |
| `src/detection/device_profiler.rs` | **NEW** - Device tracking + OUI lookup |
| `src/detection/protocol_analyzer.rs` | **NEW** - Protocol security checks + TLS parsing |
| `src/detection/mod.rs` | Wire in 3 new analyzers, new AlertSource variant |
| `src/alert/types.rs` | Add `AlertSource::DeviceSecurity` |
| `src/web/handlers.rs` | 8 new handler functions |
| `src/web/routes.rs` | 8 new routes |
| `src/main.rs` | Pass device_security config to detection task |
| `config.toml` | Add `[device_security]` section |

No new crate dependencies. DNS parsing is done from raw bytes (the wire
format is simple enough). TLS ClientHello parsing is also from raw bytes.
