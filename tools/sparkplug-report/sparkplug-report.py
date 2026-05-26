#!/usr/bin/env python3
"""Generate a one-page PNG findings report from a sparkplug-fuzzer JSONL log.

Reads the fuzzer's per-case event log (and optional SNMP walk, relay log,
and engagement YAML) and renders a single PNG suitable for inclusion in
client deliverables or quick-share Slack/email artifacts.

Default-rule classification handles common fuzzer events (anonymous CONNECT
accepted, unexpected broker disconnects, publish errors) and the user can
override or add findings via a YAML file.

Usage:
    python sparkplug-report.py --jsonl LOG [--snmp-walk PATH] [--relay-log PATH]
                               [--engagement-yaml PATH] [-o report.png]

Layout (portrait letter, 850x1100 px @ 100dpi-equivalent):

    +------------------------------------------------------------+
    | <Device name + ID>                                         |
    | Sparkplug B Fuzzer Findings — <date>                       |
    +------------------------------------------------------------+
    | Device      : <model> fw <ver>  MAC <mac>                  |
    | Network     : <ip>  <port/service list>                    |
    | Test Scope  : <N> cases / <N> categories / <duration>      |
    +------------------------------------------------------------+
    | HIGH                                                        |
    |   <findings>                                                |
    | MEDIUM                                                      |
    |   <findings>                                                |
    | LOW                                                         |
    |   <findings>                                                |
    +------------------------------------------------------------+
    | Sensors (<N>): <list>                                       |
    | Capture: <relay log + size + session count>                 |
    | Log file: <jsonl path>  |  Engagement: <user-supplied>      |
    +------------------------------------------------------------+

The YAML override (--engagement-yaml) has the shape:

    engagement: "Acme Corp Pen Test Q2 2026"
    target_label: "Production broker, US-East"
    device_override:
        model: "..."
        firmware: "..."
        mac: "..."
        ip: "..."
    findings:
      - severity: high
        title: "Authenticated XSS in Sparkplug B host UI"
        body: "<description>"
        case_id: "STRING-0042"
      - rule: AUTH_ANON_CONNECT_ACCEPTED  # override the auto-classified rule
        severity: medium                    # default was low
        title: "Anonymous CONNECT accepted (production-grade severity)"
"""
from __future__ import annotations

import argparse
import collections
import datetime as dt
import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

try:
    from PIL import Image, ImageDraw, ImageFont
except ImportError:
    print("ERROR: Pillow not installed. Run: pip install Pillow", file=sys.stderr)
    sys.exit(1)

try:
    import yaml  # optional — only needed if --engagement-yaml is used
    HAS_YAML = True
except ImportError:
    HAS_YAML = False


# =============================================================================
# Default classification rules
#
# Rule shape:
#   (rule_id, severity, title_template, evaluator(records) -> matched_records)
# =============================================================================

SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}
SEVERITY_COLORS = {
    "high":   "#b91c1c",
    "medium": "#d97706",
    "low":    "#0369a1",
    "info":   "#475569",
}


@dataclass
class Finding:
    severity: str
    title: str
    body: str = ""
    evidence: str = ""
    rule_id: str = ""

    def sort_key(self):
        return (SEVERITY_ORDER.get(self.severity, 99), self.title)


def classify_default(records: list[dict]) -> list[Finding]:
    """Apply the built-in rule set to fuzzer JSONL records. Returns findings."""
    findings = []
    by_event = collections.Counter(r.get("event") for r in records)

    # Anonymous CONNECT accepted
    if by_event.get("AUTH_ANON_CONNECT_ACCEPTED"):
        findings.append(Finding(
            severity="low",
            title="Anonymous MQTT CONNECT accepted by broker",
            body="The broker accepted the fuzzer's connection without credentials. "
                 "Acceptable on isolated lab brokers; review for production targets.",
            rule_id="AUTH_ANON_CONNECT_ACCEPTED",
        ))

    # Unexpected disconnects — broker dropped the fuzzer mid-run
    disconnects = [r for r in records if r.get("event") == "UNEXPECTED_DISCONNECT"]
    if disconnects:
        # Correlate with the TX case immediately before each disconnect
        triggering = []
        for i, r in enumerate(records):
            if r.get("event") == "UNEXPECTED_DISCONNECT":
                for j in range(i - 1, max(i - 15, -1), -1):
                    if records[j].get("dir") == "TX" and records[j].get("case_id"):
                        triggering.append(records[j]["case_id"])
                        break
        cases_str = ", ".join(triggering[:8])
        if len(triggering) > 8:
            cases_str += f", ... ({len(triggering) - 8} more)"
        findings.append(Finding(
            severity="low",
            title=f"Broker dropped fuzzer connection {len(disconnects)}× (spec-deviation)",
            body=f"Broker returned a TCP RST (paho rc=7) on malformed PUBLISH packets "
                 f"instead of the MQTT 5.0 DISCONNECT reason code §4.13.1 specifies. "
                 f"Triggering cases: {cases_str}",
            rule_id="UNEXPECTED_DISCONNECT",
        ))

    # Publish errors (client-side rejection — informational only, not a broker bug)
    pub_errors = [r for r in records if r.get("event") == "PUBLISH_ERROR"]
    if pub_errors:
        findings.append(Finding(
            severity="info",
            title=f"{len(pub_errors)} client-side publish rejections (paho refused wildcards)",
            body="paho-mqtt's client library refuses to publish topics containing "
                 "MQTT wildcards (+, #). These are correctly-rejected before reaching "
                 "the broker — not a finding, included for completeness.",
            rule_id="PUBLISH_ERROR",
        ))

    return findings


# =============================================================================
# Run-summary extraction
# =============================================================================

@dataclass
class RunSummary:
    cases_total: int = 0
    categories: int = 0
    duration_sec: float = 0.0
    log_path: str = ""
    host: str = ""
    port: int = 0
    output_dir: str = ""
    sensor_ids: list[str] = field(default_factory=list)
    relay_log: str = ""
    relay_sessions: int = 0
    relay_bytes: int = 0
    device: dict = field(default_factory=dict)
    network: dict = field(default_factory=dict)
    engagement_label: str = ""
    target_label: str = ""


def summarize_jsonl(records: list[dict], jsonl_path: str) -> RunSummary:
    """Pull what we can from the fuzzer's JSONL log itself."""
    s = RunSummary(log_path=jsonl_path)
    s.cases_total = sum(1 for r in records if r.get("dir") == "TX")
    cats = set(r.get("category") for r in records if r.get("category"))
    cats.discard(None)
    cats.discard("SETUP")
    s.categories = len(cats)

    times = sorted(r.get("ts") for r in records if r.get("ts"))
    if len(times) >= 2:
        try:
            t0 = dt.datetime.fromisoformat(times[0].rstrip("Z"))
            t1 = dt.datetime.fromisoformat(times[-1].rstrip("Z"))
            s.duration_sec = (t1 - t0).total_seconds()
        except (ValueError, AttributeError):
            pass

    # Find connect details
    for r in records:
        if r.get("event") == "CONNECTED":
            d = r.get("details", {})
            s.host = d.get("host", "")
            s.port = d.get("port", 0)
            break

    return s


def summarize_snmp(snmp_path: str | None) -> dict[str, Any]:
    """Parse snmpwalk output. Looks for sensor IDs, gateway name, firmware."""
    out: dict[str, Any] = {"sensor_ids": [], "device": {}}
    if not snmp_path or not Path(snmp_path).exists():
        return out
    text = Path(snmp_path).read_text(errors="replace")
    # Sensor IDs: lines like "iso.3.6.1.4.1.41542.2.2.1.1.<sensor_id> = Gauge32: <sensor_id>"
    out["sensor_ids"] = sorted(set(re.findall(r"41542\.2\.2\.1\.1\.(\d+)\s*=", text)))
    # Sensor types
    out["sensor_types"] = {}
    for m in re.finditer(r"41542\.2\.2\.1\.2\.(\d+)\s*=\s*STRING:\s*\"([^\"]+)\"", text):
        out["sensor_types"][m.group(1)] = m.group(2)
    return out


def summarize_relay(relay_path: str | None) -> dict[str, Any]:
    """Pull session + byte counts from a relay log."""
    out: dict[str, Any] = {}
    if not relay_path or not Path(relay_path).exists():
        return out
    text = Path(relay_path).read_text(errors="replace")
    out["sessions"] = len(re.findall(r"CLIENT CONNECT", text))
    out["bytes_size"] = Path(relay_path).stat().st_size
    out["path"] = relay_path
    return out


def apply_yaml_overrides(yaml_path: str | None, findings: list[Finding], summary: RunSummary) -> list[Finding]:
    """Merge user-supplied YAML overrides into the finding list + summary."""
    if not yaml_path:
        return findings
    if not HAS_YAML:
        print("[!] PyYAML not installed; --engagement-yaml ignored. Install with: pip install pyyaml", file=sys.stderr)
        return findings
    data = yaml.safe_load(Path(yaml_path).read_text())
    if not isinstance(data, dict):
        return findings

    if "engagement" in data:
        summary.engagement_label = str(data["engagement"])
    if "target_label" in data:
        summary.target_label = str(data["target_label"])
    if isinstance(data.get("device_override"), dict):
        summary.device.update(data["device_override"])
    if isinstance(data.get("network_override"), dict):
        summary.network.update(data["network_override"])

    for f in data.get("findings", []) or []:
        if "rule" in f:
            # Override an auto-classified finding
            for existing in findings:
                if existing.rule_id == f["rule"]:
                    if "severity" in f:
                        existing.severity = f["severity"]
                    if "title" in f:
                        existing.title = f["title"]
                    if "body" in f:
                        existing.body = f["body"]
                    break
        else:
            # Add a new user-curated finding
            findings.append(Finding(
                severity=f.get("severity", "info"),
                title=f.get("title", "(untitled finding)"),
                body=f.get("body", ""),
                evidence=f.get("evidence", ""),
                rule_id=f.get("rule_id", "user-supplied"),
            ))
    return findings


# =============================================================================
# PNG rendering
# =============================================================================

WIDTH = 850
HEIGHT = 1100
MARGIN = 40
LINE_HEIGHT = 18


def load_font(size: int, bold: bool = False) -> ImageFont.ImageFont:
    """Try DejaVu first (commonly available); fall back to default."""
    paths = [
        f"/usr/share/fonts/truetype/dejavu/DejaVuSans{'-Bold' if bold else ''}.ttf",
        f"C:\\Windows\\Fonts\\arial{'bd' if bold else ''}.ttf",
    ]
    for p in paths:
        try:
            return ImageFont.truetype(p, size)
        except (OSError, FileNotFoundError):
            continue
    return ImageFont.load_default()


def text_wrap(text: str, font: ImageFont.ImageFont, max_width: int) -> list[str]:
    """Word-wrap text to fit a pixel width. Returns line list."""
    words = text.split()
    lines = []
    cur = ""
    for w in words:
        candidate = (cur + " " + w).strip()
        bbox = font.getbbox(candidate)
        if bbox[2] - bbox[0] <= max_width:
            cur = candidate
        else:
            if cur:
                lines.append(cur)
            cur = w
    if cur:
        lines.append(cur)
    return lines


def render(report_findings: list[Finding], summary: RunSummary, snmp_info: dict, relay_info: dict, out_path: str) -> None:
    img = Image.new("RGB", (WIDTH, HEIGHT), "white")
    draw = ImageDraw.Draw(img)
    font_title = load_font(22, bold=True)
    font_subtitle = load_font(14)
    font_section = load_font(14, bold=True)
    font_body = load_font(12)
    font_mono = load_font(11)

    y = MARGIN

    # Title block
    device = summary.device
    device_str = (
        f"{device.get('model', 'Sparkplug B target')} "
        f"{('— ' + device['id']) if device.get('id') else ''}"
    ).strip()
    if not device_str:
        device_str = "Sparkplug B Fuzzer Run"
    draw.text((MARGIN, y), device_str, fill="black", font=font_title)
    y += 30
    subtitle = f"Sparkplug B Fuzzer Findings — {dt.date.today().isoformat()}"
    if summary.engagement_label:
        subtitle += f"    |    {summary.engagement_label}"
    draw.text((MARGIN, y), subtitle, fill="#475569", font=font_subtitle)
    y += 25
    draw.line([(MARGIN, y), (WIDTH - MARGIN, y)], fill="#e2e8f0", width=1)
    y += 10

    # Device + Network + Scope block
    info_lines = []
    if device:
        parts = []
        if device.get("model"):
            parts.append(device["model"])
        if device.get("firmware"):
            parts.append(f"fw {device['firmware']}")
        if device.get("mac"):
            parts.append(f"MAC {device['mac']}")
        if parts:
            info_lines.append(("Device", "   ".join(parts)))
    if summary.host:
        net = f"{summary.host}:{summary.port}"
        if summary.network.get("services"):
            net += f"   |   {summary.network['services']}"
        info_lines.append(("Network", net))
    info_lines.append((
        "Test Scope",
        f"{summary.cases_total} cases   |   {summary.categories} categories"
        + (f"   |   {summary.duration_sec:.0f}s duration" if summary.duration_sec else "")
    ))
    if summary.target_label:
        info_lines.append(("Target", summary.target_label))

    for label, value in info_lines:
        draw.text((MARGIN, y), f"{label:<12}: ", fill="#475569", font=font_section)
        draw.text((MARGIN + 100, y), value, fill="black", font=font_body)
        y += LINE_HEIGHT

    y += 10
    draw.line([(MARGIN, y), (WIDTH - MARGIN, y)], fill="#e2e8f0", width=1)
    y += 10

    # Findings block (severity-grouped)
    findings_sorted = sorted(report_findings, key=lambda f: f.sort_key())
    grouped: dict[str, list[Finding]] = collections.defaultdict(list)
    for f in findings_sorted:
        grouped[f.severity].append(f)

    findings_block_top = y
    for sev in ["high", "medium", "low", "info"]:
        if sev not in grouped:
            continue
        # Section header
        draw.text((MARGIN, y), sev.upper(), fill=SEVERITY_COLORS[sev], font=font_section)
        y += LINE_HEIGHT
        for f in grouped[sev]:
            draw.text((MARGIN + 20, y), "•", fill=SEVERITY_COLORS[sev], font=font_body)
            for line in text_wrap(f.title, font_body, WIDTH - 2 * MARGIN - 40):
                draw.text((MARGIN + 35, y), line, fill="black", font=font_body)
                y += LINE_HEIGHT - 2
            if f.body:
                for line in text_wrap(f.body, font_mono, WIDTH - 2 * MARGIN - 50):
                    draw.text((MARGIN + 45, y), line, fill="#475569", font=font_mono)
                    y += LINE_HEIGHT - 4
            y += 4
        y += 4

    if not grouped:
        draw.text((MARGIN, y), "No automated findings; manual review recommended.",
                  fill="#94a3b8", font=font_body)
        y += LINE_HEIGHT

    # Footer block — sensors / capture / engagement
    footer_y = HEIGHT - MARGIN - 90
    draw.line([(MARGIN, footer_y), (WIDTH - MARGIN, footer_y)], fill="#e2e8f0", width=1)
    fy = footer_y + 10

    if snmp_info.get("sensor_ids"):
        sensor_str = f"Sensors ({len(snmp_info['sensor_ids'])}): "
        type_summary = collections.Counter(snmp_info.get("sensor_types", {}).values())
        if type_summary:
            sensor_str += ", ".join(f"{t} ({n}x)" if n > 1 else t for t, n in type_summary.items())
        else:
            sensor_str += ", ".join(snmp_info["sensor_ids"][:6])
        for line in text_wrap(sensor_str, font_body, WIDTH - 2 * MARGIN):
            draw.text((MARGIN, fy), line, fill="black", font=font_body)
            fy += LINE_HEIGHT

    if relay_info.get("sessions"):
        relay_line = (f"Relay: {Path(relay_info.get('path', '')).name}   "
                      f"{relay_info.get('bytes_size', 0):,} bytes   "
                      f"{relay_info['sessions']} sessions")
        draw.text((MARGIN, fy), relay_line, fill="black", font=font_body)
        fy += LINE_HEIGHT

    log_line = f"Log: {Path(summary.log_path).name}"
    if summary.engagement_label:
        log_line += f"   |   Engagement: {summary.engagement_label}"
    draw.text((MARGIN, fy), log_line, fill="black", font=font_mono)
    fy += LINE_HEIGHT

    # Branding strip at the very bottom
    draw.text((MARGIN, HEIGHT - MARGIN + 4), "Generated by sparkplug-report.py / BishopFox/sparkplugFuzzer",
              fill="#94a3b8", font=font_mono)

    img.save(out_path, "PNG")


# =============================================================================
# CLI
# =============================================================================

def main():
    p = argparse.ArgumentParser(description="Generate a one-page PNG report from a sparkplug-fuzzer JSONL log",
                                formatter_class=argparse.RawDescriptionHelpFormatter,
                                epilog=__doc__)
    p.add_argument("--jsonl", required=True, help="Path to the fuzzer's sparkplug_fuzz.jsonl log")
    p.add_argument("--snmp-walk", default=None, help="Optional: snmpwalk output for sensor/device enrichment")
    p.add_argument("--relay-log", default=None, help="Optional: relay log for traffic-stats footer")
    p.add_argument("--engagement-yaml", default=None, help="Optional: YAML with engagement metadata + finding overrides")
    p.add_argument("-o", "--output", default="report.png", help="Output PNG path (default: report.png)")
    args = p.parse_args()

    records = []
    with open(args.jsonl) as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError:
                pass

    summary = summarize_jsonl(records, args.jsonl)
    snmp_info = summarize_snmp(args.snmp_walk)
    if snmp_info.get("sensor_ids"):
        summary.sensor_ids = snmp_info["sensor_ids"]
    relay_info = summarize_relay(args.relay_log)

    findings = classify_default(records)
    findings = apply_yaml_overrides(args.engagement_yaml, findings, summary)

    render(findings, summary, snmp_info, relay_info, args.output)
    print(f"[+] Wrote {args.output}")
    print(f"    {len(records)} log records  |  {len(findings)} findings  |  {summary.cases_total} fuzz cases")


if __name__ == "__main__":
    main()
