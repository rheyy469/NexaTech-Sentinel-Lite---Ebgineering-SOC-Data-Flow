#!/usr/bin/env python3
"""
NexaTech Sentinel (Lite) — Automated SOC Log Correlator
Parses Cisco IOS ACL Syslog and Ubuntu UFW firewall logs, correlates cross-layer
threat activity, assigns severity, and generates a structured Markdown incident report.

Standard library only (Python 3.10+).
"""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
import re
import sys
from typing import Any


# ---------------------------------------------------------------------------
# Regex Patterns (Section 4.2)
# ---------------------------------------------------------------------------

# Matches Cisco IOS ACL Syslog entries, e.g.:
# Dec  3 20:15:12.412: %SEC-6-IPACCESSLOGP: list EXTERNAL_IN denied tcp 203.0.113.10(51422) -> 192.168.20.10(22), 1 packet
# Dec  3 20:15:14.105: %SEC-6-IPACCESSLOGDP: list EXTERNAL_IN denied icmp 203.0.113.10 -> 192.168.20.11 (0/0), 1 packet
CISCO_SYSLOG_RE = re.compile(
    r"^(?P<timestamp>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}(?:\.\d+)?)"
    r".*?%SEC-\d+-IPACCESSLOG[A-Z]*:\s+"
    r"list\s+(?P<acl_name>\S+)\s+"
    r"(?P<action>denied|permitted)\s+"
    r"(?P<protocol>\S+)\s+"
    r"(?P<src_ip>\d{1,3}(?:\.\d{1,3}){3})(?:\((?P<src_port>\d+)\))?\s*->\s*"
    r"(?P<dst_ip>\d{1,3}(?:\.\d{1,3}){3})(?:\((?P<dst_port>\d+)\))?"
    r"(?:\s+\([^)]*\))?,\s+"
    r"(?P<packet_count>\d+)\s+packets?",
    re.IGNORECASE,
)

# Matches Ubuntu UFW kernel log entries, e.g.:
# Dec  3 20:18:01 ubuntu-soc kernel: [UFW BLOCK] IN=eth0 OUT= MAC=... SRC=203.0.113.10 DST=192.168.99.20 ... PROTO=TCP SPT=44810 DPT=22 ...
UFW_HEADER_RE = re.compile(
    r"^(?P<timestamp>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"\S+\s+kernel:\s+\[UFW\s+(?P<action>BLOCK|ALLOW|AUDIT)\]\s+(?P<fields>.+)$",
    re.IGNORECASE,
)
UFW_KV_RE = re.compile(r"([A-Z]+)=([^\s]*)")


# ---------------------------------------------------------------------------
# Service & Severity Metadata
# ---------------------------------------------------------------------------

WELL_KNOWN_SERVICES: dict[str, str] = {
    "20": "FTP-Data",
    "21": "FTP",
    "22": "SSH",
    "23": "Telnet",
    "25": "SMTP",
    "53": "DNS",
    "80": "HTTP",
    "110": "POP3",
    "123": "NTP",
    "135": "MSRPC",
    "139": "NetBIOS",
    "143": "IMAP",
    "161": "SNMP",
    "389": "LDAP",
    "443": "HTTPS",
    "445": "SMB",
    "514": "Syslog",
    "1433": "MSSQL",
    "1521": "Oracle",
    "3306": "MySQL",
    "3389": "RDP",
    "5432": "PostgreSQL",
    "5900": "VNC",
    "6379": "Redis",
    "8080": "HTTP-Alt",
    "8443": "HTTPS-Alt",
    "ICMP": "ICMP (Echo/Control)",
}

SEVERITY_RANK: dict[str, int] = {
    "CRITICAL": 4,
    "HIGH": 3,
    "MEDIUM": 2,
    "LOW": 1,
    "NONE": 0,
}

INTERNAL_ZONE_PREFIXES: dict[str, str] = {
    "172.16.10.": "DMZ (VLAN 10)",
    "192.168.20.": "Internal Staff (VLAN 20)",
    "192.168.99.": "SOC & Management (VLAN 99)",
}


# ---------------------------------------------------------------------------
# Log Parsers
# ---------------------------------------------------------------------------

def parse_cisco_log(path: Path) -> list[dict[str, Any]]:
    """Parse Cisco IOS ACL syslog entries into normalized event dictionaries."""
    events: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            match = CISCO_SYSLOG_RE.search(line)
            if not match:
                continue

            protocol = match.group("protocol").upper()
            raw_action = match.group("action").lower()
            action = "BLOCK" if raw_action == "denied" else "ALLOW"
            dst_port = match.group("dst_port") or ("ICMP" if protocol == "ICMP" else "N/A")
            src_port = match.group("src_port") or "N/A"

            events.append(
                {
                    "source_type": "CISCO_ACL",
                    "timestamp": match.group("timestamp"),
                    "src_ip": match.group("src_ip"),
                    "dst_ip": match.group("dst_ip"),
                    "protocol": protocol,
                    "dst_port": dst_port,
                    "action": action,
                    "src_port": src_port,
                    "acl_name": match.group("acl_name"),
                    "packet_count": int(match.group("packet_count")),
                }
            )
    return events


def parse_ufw_log(path: Path) -> list[dict[str, Any]]:
    """Parse Ubuntu UFW kernel log entries into normalized event dictionaries."""
    events: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            match = UFW_HEADER_RE.search(line)
            if not match:
                continue

            kv = dict(UFW_KV_RE.findall(match.group("fields")))
            src_ip = kv.get("SRC", "")
            dst_ip = kv.get("DST", "")
            if not src_ip or not dst_ip:
                continue

            protocol = kv.get("PROTO", "UNKNOWN").upper()
            action = match.group("action").upper()
            dst_port = kv.get("DPT") or ("ICMP" if protocol == "ICMP" else "N/A")
            src_port = kv.get("SPT") or "N/A"

            events.append(
                {
                    "source_type": "LINUX_UFW",
                    "timestamp": match.group("timestamp"),
                    "src_ip": src_ip,
                    "dst_ip": dst_ip,
                    "protocol": protocol,
                    "dst_port": dst_port,
                    "action": action,
                    "src_port": src_port,
                    "interface": kv.get("IN", "N/A"),
                    "packet_count": 1,
                }
            )
    return events


# ---------------------------------------------------------------------------
# Correlation & Severity Classification (Section 4.3)
# ---------------------------------------------------------------------------

def classify_severity(
    total_blocks: int,
    distinct_ports: int,
    cross_layer: bool,
    threshold: int,
) -> str:
    """Assign severity according to Section 4.3 rules."""
    if cross_layer and total_blocks >= threshold:
        return "CRITICAL"
    if total_blocks >= threshold or distinct_ports >= 3:
        return "HIGH"
    if 2 <= total_blocks < threshold:
        return "MEDIUM"
    return "LOW"


def classify_assessment(
    dst_ips: set[str],
    numeric_ports: set[str],
    cross_layer: bool,
    total_blocks: int,
) -> str:
    """Derive a concise behavioral assessment for a threat actor."""
    is_vertical_scan = len(numeric_ports) >= 3
    is_horizontal_sweep = len(dst_ips) >= 2
    targets_internal = any(
        ip.startswith("192.168.20.") or ip.startswith("192.168.99.") for ip in dst_ips
    )

    if cross_layer and is_vertical_scan and is_horizontal_sweep:
        return "Cross-Layer Port Scan & Horizontal Sweep"
    if cross_layer and is_vertical_scan:
        return "Cross-Layer Port Scan"
    if cross_layer:
        return "Cross-Layer Unauthorized Intrusion Attempt"
    if is_vertical_scan and is_horizontal_sweep:
        return "Vertical Port Scan & Horizontal Sweep"
    if is_vertical_scan:
        return "Vertical Port Scan"
    if is_horizontal_sweep:
        return "Horizontal Network Sweep"
    if targets_internal and total_blocks >= 2:
        return "Unauthorized Internal Probe"
    if total_blocks >= 2:
        return "Repeated Blocked Access Attempts"
    return "Isolated Blocked Probe"


def correlate_events(
    events: list[dict[str, Any]],
    threshold: int,
) -> dict[str, Any]:
    """Aggregate blocked events by source IP and compute SOC analytics."""
    blocked_events = [e for e in events if e["action"] == "BLOCK"]

    actors_raw: dict[str, dict[str, Any]] = defaultdict(
        lambda: {
            "cisco_blocks": 0,
            "ufw_blocks": 0,
            "dst_ips": set(),
            "dst_ports": set(),
            "numeric_ports": set(),
            "protocols": set(),
        }
    )
    port_counter: Counter[str] = Counter()

    for ev in blocked_events:
        src = ev["src_ip"]
        entry = actors_raw[src]
        if ev["source_type"] == "CISCO_ACL":
            entry["cisco_blocks"] += 1
        elif ev["source_type"] == "LINUX_UFW":
            entry["ufw_blocks"] += 1

        entry["dst_ips"].add(ev["dst_ip"])
        entry["protocols"].add(ev["protocol"])

        port = ev["dst_port"]
        if port and port != "N/A":
            entry["dst_ports"].add(port)
            if port.isdigit():
                entry["numeric_ports"].add(port)
            port_counter[port] += 1

    actors: list[dict[str, Any]] = []
    for src_ip, data in actors_raw.items():
        total_blocks = data["cisco_blocks"] + data["ufw_blocks"]
        cross_layer = data["cisco_blocks"] > 0 and data["ufw_blocks"] > 0
        severity = classify_severity(
            total_blocks=total_blocks,
            distinct_ports=len(data["numeric_ports"]),
            cross_layer=cross_layer,
            threshold=threshold,
        )
        assessment = classify_assessment(
            dst_ips=data["dst_ips"],
            numeric_ports=data["numeric_ports"],
            cross_layer=cross_layer,
            total_blocks=total_blocks,
        )
        actors.append(
            {
                "src_ip": src_ip,
                "severity": severity,
                "cisco_blocks": data["cisco_blocks"],
                "ufw_blocks": data["ufw_blocks"],
                "total_blocks": total_blocks,
                "cross_layer": cross_layer,
                "targeted_ips": sorted(data["dst_ips"]),
                "targeted_ports": sorted(
                    data["dst_ports"],
                    key=lambda p: (0, int(p)) if p.isdigit() else (1, p),
                ),
                "assessment": assessment,
            }
        )

    actors.sort(
        key=lambda a: (
            -SEVERITY_RANK[a["severity"]],
            -a["total_blocks"],
            a["src_ip"],
        )
    )

    highest_severity = actors[0]["severity"] if actors else "NONE"

    return {
        "total_events": len(events),
        "total_blocked": len(blocked_events),
        "unique_attackers": len(actors),
        "highest_severity": highest_severity,
        "actors": actors,
        "top_ports": port_counter.most_common(),
    }


# ---------------------------------------------------------------------------
# Report Generation (Section 4.4)
# ---------------------------------------------------------------------------

def build_recommendations(analysis: dict[str, Any]) -> list[str]:
    """Generate concrete firewall/ACL hardening recommendations based on findings."""
    recs: list[str] = []
    actors = analysis["actors"]
    top_ports = {port for port, _ in analysis["top_ports"]}

    critical_ips = [a["src_ip"] for a in actors if a["severity"] == "CRITICAL"]
    high_ips = [a["src_ip"] for a in actors if a["severity"] == "HIGH"]
    cross_layer_ips = [a["src_ip"] for a in actors if a["cross_layer"]]

    if critical_ips or high_ips:
        offenders = ", ".join(f"`{ip}`" for ip in critical_ips + high_ips)
        recs.append(
            f"**Immediate Perimeter Block:** Add explicit top-of-list deny entries on `R2` "
            f"(`ip access-list extended EXTERNAL_IN`) for high-risk source IP(s) {offenders} "
            f"before the `permit` rules to drop all traffic—including HTTP/HTTPS—from active scanners."
        )

    if cross_layer_ips:
        offenders = ", ".join(f"`{ip}`" for ip in cross_layer_ips)
        recs.append(
            f"**Investigate Cross-Layer Telemetry ({offenders}):** The same external IP(s) "
            f"triggered blocks on both the Cisco perimeter router (`R2`) and Ubuntu host firewall (`UFW`). "
            f"Verify routing and VLAN 99 (`192.168.99.0/24`) segmentation to ensure no bypass path or "
            f"misconfigured NAT/forwarding exposes SOC management hosts directly to untrusted networks."
        )

    if {"22", "23", "3389"} & top_ports:
        recs.append(
            "**Harden Remote Administration Ports (SSH/22, Telnet/23, RDP/3389):** Disable legacy "
            "Telnet (`23`) across all network devices (`transport input ssh`), restrict SSH (`22`) and "
            "RDP (`3389`) strictly to management jump hosts, and enable rate limiting (`ufw limit 22/tcp`) "
            "or Fail2Ban on Linux endpoints."
        )

    if {"445", "3306", "514"} & top_ports:
        recs.append(
            "**Isolate Internal & Management Services (SMB/445, MySQL/3306, Syslog/514):** Confirm "
            "that `R2` `EXTERNAL_IN` drops all inbound traffic to `192.168.20.0/24` and `192.168.99.0/24`, "
            "and configure Ubuntu UFW on `Syslog-NTP-Server` to accept UDP/514 and UDP/123 exclusively "
            "from authorized internal device IPs (`R1`, `R2`, `SW1`)."
        )

    recs.append(
        "**Enable Passive Inspection & Continuous Monitoring:** Capture full packet payloads via "
        "`SW1` SPAN mirror (`Fa0/24` -> `Sniffer-PC`) for any `CRITICAL` or `HIGH` source IP to "
        "inspect application-layer probes against `Web-Server` (`172.16.10.10`), and verify NTP "
        "synchronization (`192.168.99.10`) across all devices for accurate forensic timelines."
    )

    return recs


def render_markdown_report(
    analysis: dict[str, Any],
    input_files: list[str],
    threshold: int,
) -> str:
    """Render the correlated SOC findings into a structured Markdown report."""
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    files_str = ", ".join(f"`{f}`" for f in input_files)

    lines: list[str] = [
        "# NexaTech Sentinel (Lite) — SOC Incident Report",
        "",
        "## 1. Report Header",
        "",
        f"- **Generated At:** {generated_at}",
        f"- **Analyzed Input Files:** {files_str}",
        f"- **Detection Threshold:** `{threshold}` blocked events per source IP",
        "",
        "---",
        "",
        "## 2. Executive Summary",
        "",
        "| Metric | Value |",
        "| :--- | :--- |",
        f"| **Total Events Parsed** | {analysis['total_events']} |",
        f"| **Total Blocked Events** | {analysis['total_blocked']} |",
        f"| **Unique Attacker IPs** | {analysis['unique_attackers']} |",
        f"| **Highest Severity Detected** | **{analysis['highest_severity']}** |",
        "",
        "---",
        "",
        "## 3. Threat Actor / Source IP Breakdown",
        "",
    ]

    if analysis["actors"]:
        lines.extend(
            [
                "| Source IP | Severity | Cisco Blocks | UFW Blocks | Targeted IPs | Targeted Ports | Assessment |",
                "| :--- | :---: | :---: | :---: | :--- | :--- | :--- |",
            ]
        )
        for actor in analysis["actors"]:
            ips_str = ", ".join(f"`{ip}`" for ip in actor["targeted_ips"])
            ports_str = ", ".join(f"`{p}`" for p in actor["targeted_ports"]) or "N/A"
            lines.append(
                f"| `{actor['src_ip']}` | **{actor['severity']}** | "
                f"{actor['cisco_blocks']} | {actor['ufw_blocks']} | "
                f"{ips_str} | {ports_str} | {actor['assessment']} |"
            )
    else:
        lines.append("_No blocked threat activity detected in the provided logs._")

    lines.extend(
        [
            "",
            "---",
            "",
            "## 4. Top Targeted Ports & Services",
            "",
        ]
    )

    if analysis["top_ports"]:
        lines.extend(
            [
                "| Rank | Destination Port | Service | Blocked Attempts |",
                "| :---: | :---: | :--- | :---: |",
            ]
        )
        for rank, (port, count) in enumerate(analysis["top_ports"], start=1):
            service = WELL_KNOWN_SERVICES.get(port, "Unknown / Custom")
            lines.append(f"| {rank} | `{port}` | {service} | {count} |")
    else:
        lines.append("_No targeted destination ports recorded._")

    lines.extend(
        [
            "",
            "---",
            "",
            "## 5. Actionable Mitigation Recommendations",
            "",
        ]
    )

    for idx, rec in enumerate(build_recommendations(analysis), start=1):
        lines.append(f"{idx}. {rec}")

    lines.append("")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# CLI Entrypoint (Section 4.1)
# ---------------------------------------------------------------------------

def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="NexaTech Sentinel (Lite) — Cross-Layer SOC Log Correlator",
    )
    parser.add_argument(
        "--cisco",
        type=Path,
        default=None,
        help="Path to Cisco IOS ACL Syslog export file (optional if --ufw is provided).",
    )
    parser.add_argument(
        "--ufw",
        type=Path,
        default=None,
        help="Path to Ubuntu UFW firewall log file (optional if --cisco is provided).",
    )
    parser.add_argument(
        "--threshold",
        type=int,
        default=5,
        help="Blocked event threshold per source IP for HIGH/CRITICAL classification (default: 5).",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=Path("incident_report.md"),
        help="Output path for the generated Markdown report (default: incident_report.md).",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if not args.cisco and not args.ufw:
        parser.error("At least one input log file (--cisco or --ufw) must be provided.")

    if args.threshold < 1:
        parser.error("--threshold must be a positive integer (>= 1).")

    events: list[dict[str, Any]] = []
    input_files: list[str] = []

    if args.cisco:
        if not args.cisco.is_file():
            print(f"[ERROR] Cisco syslog file not found: {args.cisco}", file=sys.stderr)
            return 1
        events.extend(parse_cisco_log(args.cisco))
        input_files.append(args.cisco.as_posix())

    if args.ufw:
        if not args.ufw.is_file():
            print(f"[ERROR] UFW log file not found: {args.ufw}", file=sys.stderr)
            return 1
        events.extend(parse_ufw_log(args.ufw))
        input_files.append(args.ufw.as_posix())

    analysis = correlate_events(events, threshold=args.threshold)
    report_md = render_markdown_report(
        analysis=analysis,
        input_files=input_files,
        threshold=args.threshold,
    )

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(report_md, encoding="utf-8")

    print(
        f"[OK] Parsed {analysis['total_events']} events "
        f"({analysis['total_blocked']} blocked, {analysis['unique_attackers']} unique attacker IPs, "
        f"highest severity: {analysis['highest_severity']})."
    )
    print(f"[OK] Incident report written to: {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
