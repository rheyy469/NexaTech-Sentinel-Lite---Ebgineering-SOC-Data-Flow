# NexaTech Sentinel (Lite) — SOC Incident Report

## 1. Report Header

- **Generated At:** 2026-12-03 13:09:49 UTC
- **Analyzed Input Files:** `logs/sample_cisco_syslog.log`, `logs/sample_ufw.log`
- **Detection Threshold:** `5` blocked events per source IP

---

## 2. Executive Summary

| Metric | Value |
| :--- | :--- |
| **Total Events Parsed** | 23 |
| **Total Blocked Events** | 20 |
| **Unique Attacker IPs** | 4 |
| **Highest Severity Detected** | **CRITICAL** |

---

## 3. Threat Actor / Source IP Breakdown

| Source IP | Severity | Cisco Blocks | UFW Blocks | Targeted IPs | Targeted Ports | Assessment |
| :--- | :---: | :---: | :---: | :--- | :--- | :--- |
| `203.0.113.10` | **CRITICAL** | 7 | 4 | `172.16.10.10`, `192.168.20.10`, `192.168.20.11`, `192.168.99.10`, `192.168.99.20` | `22`, `23`, `445`, `514`, `3306`, `3389`, `8080`, `ICMP` | Cross-Layer Port Scan & Horizontal Sweep |
| `203.0.113.45` | **HIGH** | 5 | 0 | `172.16.10.10`, `192.168.20.10` | `21`, `22`, `3306`, `3389`, `8080` | Vertical Port Scan & Horizontal Sweep |
| `198.51.100.77` | **MEDIUM** | 0 | 3 | `192.168.99.20` | `22`, `445` | Unauthorized Internal Probe |
| `192.0.2.15` | **LOW** | 1 | 0 | `172.16.10.10` | `23` | Isolated Blocked Probe |

---

## 4. Top Targeted Ports & Services

| Rank | Destination Port | Service | Blocked Attempts |
| :---: | :---: | :--- | :---: |
| 1 | `22` | SSH | 6 |
| 2 | `445` | SMB | 3 |
| 3 | `23` | Telnet | 2 |
| 4 | `3389` | RDP | 2 |
| 5 | `8080` | HTTP-Alt | 2 |
| 6 | `3306` | MySQL | 2 |
| 7 | `ICMP` | ICMP (Echo/Control) | 1 |
| 8 | `514` | Syslog | 1 |
| 9 | `21` | FTP | 1 |

---

## 5. Actionable Mitigation Recommendations

1. **Immediate Perimeter Block:** Add explicit top-of-list deny entries on `R2` (`ip access-list extended EXTERNAL_IN`) for high-risk source IP(s) `203.0.113.10`, `203.0.113.45` before the `permit` rules to drop all traffic—including HTTP/HTTPS—from active scanners.
2. **Investigate Cross-Layer Telemetry (`203.0.113.10`):** The same external IP(s) triggered blocks on both the Cisco perimeter router (`R2`) and Ubuntu host firewall (`UFW`). Verify routing and VLAN 99 (`192.168.99.0/24`) segmentation to ensure no bypass path or misconfigured NAT/forwarding exposes SOC management hosts directly to untrusted networks.
3. **Harden Remote Administration Ports (SSH/22, Telnet/23, RDP/3389):** Disable legacy Telnet (`23`) across all network devices (`transport input ssh`), restrict SSH (`22`) and RDP (`3389`) strictly to management jump hosts, and enable rate limiting (`ufw limit 22/tcp`) or Fail2Ban on Linux endpoints.
4. **Isolate Internal & Management Services (SMB/445, MySQL/3306, Syslog/514):** Confirm that `R2` `EXTERNAL_IN` drops all inbound traffic to `192.168.20.0/24` and `192.168.99.0/24`, and configure Ubuntu UFW on `Syslog-NTP-Server` to accept UDP/514 and UDP/123 exclusively from authorized internal device IPs (`R1`, `R2`, `SW1`).
5. **Enable Passive Inspection & Continuous Monitoring:** Capture full packet payloads via `SW1` SPAN mirror (`Fa0/24` -> `Sniffer-PC`) for any `CRITICAL` or `HIGH` source IP to inspect application-layer probes against `Web-Server` (`172.16.10.10`), and verify NTP synchronization (`192.168.99.10`) across all devices for accurate forensic timelines.
