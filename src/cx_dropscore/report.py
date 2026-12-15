"""Markdown report rendering."""

from __future__ import annotations

from collections import Counter

from cx_dropscore import __version__
from cx_dropscore.checks import (
    Analysis,
    Severity,
    duplicate_serials,
    pct,
    ratio,
    top_drop_queue,
    transceiver_verdict,
)
from cx_dropscore.parsers import RX, TX


def _table(headers: list[str], rows: list[list[object]]) -> str:
    if not rows:
        return "_none_\n"
    lines = ["| " + " | ".join(headers) + " |", "|" + "---|" * len(headers)]
    lines += ["| " + " | ".join(str(c).replace("|", "\\|") for c in row) + " |" for row in rows]
    return "\n".join(lines) + "\n"


def _interface_rows(a: Analysis, top: int) -> list[list[object]]:
    rows = []
    for ifc in a.interfaces.values():
        if ifc.kind != "port":
            continue
        rx_drop, tx_drop = ifc.stat("Dropped", RX), ifc.stat("Dropped", TX)
        errors = ifc.stat("Errors", RX)
        if not (rx_drop or tx_drop or errors):
            continue
        tx_pkts = ifc.stat("Packets", TX)
        q = top_drop_queue(a.queues.get(ifc.name, {}))
        rows.append((rx_drop + tx_drop + errors, [
            ifc.name,
            "up" if ifc.oper_up else "down",
            ifc.speed_mbps or "-",
            f"{ifc.rate('Utilization %', RX):.1f} / {ifc.rate('Utilization %', TX):.1f}",
            f"{rx_drop:,}",
            f"{tx_drop:,}",
            pct(ratio(tx_drop, tx_pkts + tx_drop)),
            q[0] if q else "-",
            f"{ifc.stat('CRC/FCS', RX):,}",
            f"{ifc.stat('Runts', RX):,}",
            ifc.link_transitions,
        ]))
    rows.sort(key=lambda r: r[0], reverse=True)
    return [r for _, r in rows[:top]]


def _queue_rows(a: Analysis, top: int) -> list[list[object]]:
    rows = [
        (q.drops, [port, qname, f"{q.tx_packets:,}", f"{q.drops:,}", pct(ratio(q.drops, q.tx_packets + q.drops))])
        for port, queues in a.queues.items()
        for qname, q in queues.items()
        if q.drops
    ]
    rows.sort(key=lambda r: r[0], reverse=True)
    return [r for _, r in rows[:top]]


def _copp_rows(a: Analysis) -> list[list[object]]:
    uptime = a.system.uptime_s
    rows = []
    for c in sorted(a.copp.values(), key=lambda c: c.dropped, reverse=True):
        total = c.passed + c.dropped
        if not total:
            continue
        rows.append([
            c.name,
            c.rate_pps if c.rate_pps is not None else "-",
            f"{c.passed:,}",
            f"{c.dropped:,}",
            pct(ratio(c.dropped, total)),
            f"{total / uptime:.1f}" if uptime else "-",
        ])
    return rows


def _power(a: Analysis, port: str) -> str:
    """Worst (lowest) Rx / Tx across lanes, in dBm."""
    dom = a.dom.get(port)
    if not dom:
        return "-"
    rx = [lane.rx_dbm for lane in dom.lanes if lane.rx_dbm is not None]
    tx = [lane.tx_dbm for lane in dom.lanes if lane.tx_dbm is not None]

    def worst(values: list[float]) -> str:
        return f"{min(values):.2f}" if values else "n/a"

    return f"{worst(rx)} / {worst(tx)}"


def _xcvr_rows(a: Analysis) -> list[list[object]]:
    dups = duplicate_serials(a.transceivers)
    rows = []
    for x in a.transceivers.values():
        verdict, _, reasons = transceiver_verdict(x, dups)
        rows.append([
            x.port,
            x.type + ("*" if x.unsupported else ""),
            x.product or "--",
            x.serial or "--",
            len(x.serial) if x.serial else "-",
            " ".join(v for v in (x.vendor_name, x.vendor_part) if v) or "-",
            _power(a, x.port),
            f"**{verdict}**" if verdict != "OK" else verdict,
            "; ".join(reasons) or "-",
        ])
    return rows


def render(a: Analysis, top: int = 20) -> str:
    s = a.system
    counts = Counter(f.severity for f in a.findings)
    out = [
        f"# cx-dropscore report - {s.hostname or 'unknown host'}\n",
        f"- **Platform:** {s.product or '-'}",
        f"- **Version:** {s.version or '-'}",
        f"- **Uptime:** {s.uptime_text or '-'}",
        f"- **Show tech executed:** {a.showtech.executed_on or '-'}",
        f"- **Source:** `{a.showtech.source or '-'}`",
        f"- **Diag-dumps:** {', '.join(sorted(a.showtech.diagdumps)) or '-'}\n",
        f"## Score: {a.score}/100\n",
        f"CRITICAL: {counts[Severity.CRITICAL]} | WARNING: {counts[Severity.WARNING]} | "
        f"INFO: {counts[Severity.INFO]}  ",
        "_Score = 100 - 15 x CRITICAL - 5 x WARNING. Counters are cumulative since boot or last clear._\n",
        "## Findings\n",
        _table(
            ["Severity", "Category", "Object", "Finding", "Evidence"],
            [[f.severity.name, f.category, f.obj, f.message, f.evidence] for f in a.findings],
        ),
        f"## Interfaces with drops/errors (top {top})\n",
        _table(
            ["Port", "State", "Speed", "Util RX/TX %", "RX drop", "TX drop", "TX drop %",
             "Top queue", "CRC", "Runts", "Flaps"],
            _interface_rows(a, top),
        ),
        f"## Egress queue drops (top {top})\n",
        _table(["Port", "Queue", "TX packets", "Drops", "Drop %"], _queue_rows(a, top)),
        "## CoPP\n",
        _table(["Class", "Rate (pps)", "Passed", "Dropped", "Drop %", "Avg pps since boot"], _copp_rows(a)),
        "## Transceivers\n",
        _table(["Port", "Type", "PN", "SN", "SN len", "EEPROM vendor", "Rx / Tx dBm", "Verdict", "Reasons"],
               _xcvr_rows(a)),
    ]
    if a.missing_commands:
        out += ["## Missing data\n", "\n".join(f"- `{c}`" for c in a.missing_commands) + "\n"]
    out.append(f"---\n_Generated by cx-dropscore {__version__}_\n")
    return "\n".join(out)
