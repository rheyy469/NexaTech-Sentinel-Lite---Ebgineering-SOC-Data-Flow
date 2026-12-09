```
- `--cisco`: Path to Cisco Syslog export file (optional if `--ufw` is provided).
- `--ufw`: Path to Ubuntu UFW firewall log file (optional if `--cisco` is provided).
- `--threshold`: Integer threshold of blocked attempts from a single source IP to classify as `HIGH` severity / Port Scan behavior (default: `5`).
- `--out`: Output path for the generated Markdown report (default: `incident_report.md`).

### 4.2 Expected Input Log Formats (for Regex Parsers)

1. **Cisco IOS ACL Syslog Format (`logs/sample_cisco_syslog.log`):**
   ```text
   Dec  3 20:15:12.412: %SEC-6-IPACCESSLOGP: list EXTERNAL_IN denied tcp 203.0.113.10(51422) -> 192.168.20.10(22), 1 packet
   Dec  3 20:15:14.105: %SEC-6-IPACCESSLOGDP: list EXTERNAL_IN denied icmp 203.0.113.10 -> 192.168.20.11 (0/0), 1 packet
   ```
   *Fields to extract:* `timestamp`, `acl_name`, `action` (`denied`/`permitted`), `protocol` (`tcp`/`udp`/`icmp`), `src_ip`, `src_port` (if present), `dst_ip`, `dst_port` (if present), `packet_count`.

2. **Ubuntu UFW Log Format (`logs/sample_ufw.log`):**
   ```text
   Dec  3 20:18:01 ubuntu-soc kernel: [UFW BLOCK] IN=eth0 OUT= MAC=00:0c:29:aa:bb:cc SRC=203.0.113.10 DST=192.168.99.20 LEN=60 TOS=0x00 PREC=0x00 TTL=64 ID=12345 DF PROTO=TCP SPT=44810 DPT=22 WINDOW=64240 RES=0x00 SYN URGP=0
   ```
   *Fields to extract:* `timestamp`, `action` (`BLOCK`/`ALLOW`), `interface` (`IN`), `src_ip` (`SRC`), `dst_ip` (`DST`), `protocol` (`PROTO`), `src_port` (`SPT`), `dst_port` (`DPT`).

### 4.3 Detection & Correlation Logic
- Normalize events from both sources into a unified internal event dictionary:
  `{ "source_type": "CISCO_ACL" | "LINUX_UFW", "timestamp": str, "src_ip": str, "dst_ip": str, "protocol": str, "dst_port": str, "action": str }`.
- Aggregate events by `src_ip`:
  - Total blocked events count.
  - Distinct destination IPs targeted (detect horizontal sweep).
  - Distinct destination ports targeted (detect vertical port scan).
  - Cross-layer correlation: Flag if the same `src_ip` triggers alerts in **both** `CISCO_ACL` and `LINUX_UFW`.
- Assign Severity:
  - **CRITICAL:** `src_ip` appears in both Cisco Syslog and UFW logs AND exceeds `--threshold`.
  - **HIGH:** Total blocked events >= `--threshold` OR distinct targeted ports >= 3.
  - **MEDIUM:** Blocked events between `2` and `threshold - 1`.
  - **LOW:** Single isolated blocked packet (`1`).

### 4.4 Output Report Schema (`incident_report.md`)
The generated Markdown file must include:
1. **Report Header:** Generation timestamp, analyzed input files, and detection threshold.
2. **Executive Summary Table:** Total events parsed, total blocked events, unique attacker IPs, and highest severity level detected.
3. **Threat Actor / Source IP Breakdown Table:** Columns for `Source IP`, `Severity`, `Cisco Blocks`, `UFW Blocks`, `Targeted IPs`, `Targeted Ports`, and `Assessment` (e.g., *Cross-Layer Port Scan*, *Unauthorized Internal Probe*).
4. **Top Targeted Ports & Services:** Ranked breakdown of targeted destination ports.
5. **Actionable Mitigation Recommendations:** Concrete firewall/ACL hardening steps based on detected findings.

---

## 5. Required Repository Scaffolding (Deliverable for Agent)

Generate the following directory tree and starter files:

```text
nexatech-sentinel-lite/
├── configs/
│   ├── r1_isp.ios                 # Starter Cisco IOS config template for R1
│   ├── r2_edge_security.ios       # Starter Cisco IOS config template for R2 (VLANs, ACLs, NTP, Syslog)
│   └── sw1_distribution.ios       # Starter Cisco IOS config template for SW1 (VLANs, Trunk, SPAN)
├── docs/
│   ├── architecture-topology.png  # (Placeholder / Keep empty for user Draw.io export)
│   └── soc-data-flowchart.png     # (Placeholder / Keep empty for user Draw.io export)
├── logs/
│   ├── sample_cisco_syslog.log    # Realistic sample Cisco ACL syslog entries for testing
│   └── sample_ufw.log             # Realistic sample Ubuntu UFW block entries for testing
├── packet-tracer/
│   └── .gitkeep                   # Directory for .pkt simulation file
├── scripts/
│   └── soc_log_correlator.py      # Full working implementation matching Section 4
├── incident_report.md             # Sample generated output from running the script on sample logs
└── README.md                      # Minimal project title & placeholder only (to be written later)
```

---

## 6. Lab Topology & Infrastructure Alignment Notes

- **Packet Tracer Simulation Scope (9 Core Devices):** The Cisco Packet Tracer topology comprises 9 core network devices: `External-PC` (`203.0.113.10`), `R1` (`203.0.113.1` / `10.255.255.1`), `R2` (`10.255.255.2` / Router-on-a-Stick), `SW1` (`192.168.99.2`), `Web-Server` (`172.16.10.10`), `PC-Admin` (`192.168.20.10`), `PC-Staff` (`192.168.20.11`), `Syslog-NTP-Server` (`192.168.99.10`), and `Sniffer-PC` (Passive SPAN, No IP).
- **Simulated Linux Firewall Host (`ubuntu-soc`):** Host `ubuntu-soc` (`192.168.99.20`) is not a Packet Tracer node; it is a simulated Linux UFW firewall log source represented by `logs/sample_ufw.log` to validate cross-layer correlation in `scripts/soc_log_correlator.py`.
- **DMZ `Web-Server` Services:** `Web-Server` (`172.16.10.10`, `VLAN 10`) exposes both `HTTP (80)` and `HTTPS (443)`, permitted inbound via `R2` Extended ACL `EXTERNAL_IN`.
- **SW1 Physical Port Standard (`configs/sw1_distribution.ios`):**
  - `Fa0/1`: 802.1Q Trunk to `R2` (`VLAN 10, 20, 99`)
  - `Fa0/2`: `Web-Server` (Access `VLAN 10` — DMZ)
  - `Fa0/10`: `PC-Admin` (Access `VLAN 20` — Internal Staff)
  - `Fa0/11`: `PC-Staff` (Access `VLAN 20` — Internal Staff)
  - `Fa0/20`: `Syslog-NTP-Server` (Access `VLAN 99` — SOC & Management)
  - `Fa0/24`: `Sniffer-PC` (SPAN Destination Port, No IP)
  - Unused ports administratively shut down: `Fa0/3–9`, `Fa0/12–19`, `Fa0/21–23`, `Gi0/1–2`
