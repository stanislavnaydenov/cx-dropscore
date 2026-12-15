"""Rules that turn parsed data into findings."""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from enum import IntEnum

from cx_dropscore.parsers import (
    RX,
    TX,
    CoppClass,
    Dom,
    Interface,
    Pluggable,
    QueueStats,
    SystemInfo,
    Transceiver,
    parse_copp,
    parse_dom,
    parse_extended,
    parse_interfaces,
    parse_pluggables,
    parse_queues,
    parse_system,
    parse_transceivers,
)
from cx_dropscore.showtech import ShowTech

DROP_RATIO_WARN = 1e-4
DROP_RATIO_CRIT = 1e-2
ERR_RATIO_WARN = 1e-6
ERR_RATIO_CRIT = 1e-4
UTIL_WARN = 70.0
UTIL_CRIT = 90.0
BURST_UTIL_MAX = 10.0
FLAP_WARN = 50
COPP_DROP_WARN = 1e-2
COPP_DROP_CRIT = 1e-1
FLOOD_MIN_PORTS = 3
FLOOD_MIN_DROPS = 1000
FLOOD_TOLERANCE = 0.01
MIN_COUNT = 100
DISCARD_MIN = 1000
HPE_SERIAL_LEN = 10
NO_LIGHT_DBM = -30.0
RX_MARGIN_DB = 2.0

# EEPROM vendor names seen on HPE-coded optics with 10-char HPE serials in field bundles
KNOWN_OEM_VENDORS = frozenset({
    "AMPHENOL", "AOI", "AVAGO", "EOPTOLINK", "FCI ELECTRONICS", "FINISAR CORP", "FIT HON TENG",
    "FOIT", "FOXCONN", "HISENSE", "HPE", "LIGENT PHOTONICS", "LUXSHARE-ICT", "MERGEOPTICS GMBH",
    "METHODE ELEC", "PROCURVE-OCP", "SOURCEPHOTONICS", "WTD",
})
# Third-party brands / programmable-optic vendors; seen re-coded as HPE and reported "supported"
THIRD_PARTY_VENDORS = frozenset({
    "BLUEOPTICS", "CISCO", "FLEXOPTIX", "FORTINET", "FS", "FS.COM", "OEM", "PROLABS",
    "SMARTOPTICS", "SOLID-OPTICS",
})

COPP_HINTS = {
    "arp-broadcast": "ARP broadcast flood to CPU - check for L2 loop, scanning host or oversized broadcast domain",
    "arp-unicast": "high ARP unicast rate to CPU",
    "dhcp": "DHCP flood to CPU - check for DHCP storm or misbehaving client/relay",
    "default": "unclassified traffic to CPU - check cpurx copy-reason counters",
    "unknown-multicast": "unknown multicast punted to CPU",
}

REQUIRED_COMMANDS = (
    "show system",
    "show interface",
    "show interface queues",
    "show interface extended",
    "show copp-policy statistics",
    "show copp-policy configuration commands",
    "show interface transceiver",
    "show interface transceiver detail",
    "show interface dom",
    "diag interface transceiver all",
)


class Severity(IntEnum):
    INFO = 1
    WARNING = 2
    CRITICAL = 3


@dataclass
class Finding:
    severity: Severity
    category: str
    obj: str
    message: str
    evidence: str = ""


@dataclass
class Analysis:
    showtech: ShowTech
    system: SystemInfo
    interfaces: dict[str, Interface]
    queues: dict[str, dict[str, QueueStats]]
    extended: dict[str, dict[str, int]]
    copp: dict[str, CoppClass]
    transceivers: dict[str, Transceiver]
    pluggables: dict[str, Pluggable] = field(default_factory=dict)
    dom: dict[str, Dom] = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)
    missing_commands: list[str] = field(default_factory=list)

    @property
    def score(self) -> int:
        counts = Counter(f.severity for f in self.findings)
        return max(0, 100 - 15 * counts[Severity.CRITICAL] - 5 * counts[Severity.WARNING])


def ratio(part: float, whole: float) -> float:
    return part / whole if whole else 0.0


def natural_key(text: str) -> list[int | str]:
    """Sort 1/1/2 before 1/1/10."""
    return [int(t) if t.isdigit() else t for t in re.split(r"(\d+)", text)]


def pct(value: float) -> str:
    if value == 0:
        return "0%"
    if value < 1e-4:
        return "<0.01%"
    return f"{value * 100:.2f}%"


def _grade(value: float, warn: float, crit: float) -> Severity | None:
    if value >= crit:
        return Severity.CRITICAL
    if value >= warn:
        return Severity.WARNING
    return None


def avg_util_since_boot(ifc: Interface, direction: int, uptime_s: int | None) -> float | None:
    """Average utilisation % over the counter lifetime (assumes counters not cleared since boot)."""
    if not uptime_s or not ifc.speed_mbps:
        return None
    return ifc.stat("Bytes", direction) * 8 / uptime_s / (ifc.speed_mbps * 1e6) * 100


def top_drop_queue(queues: dict[str, QueueStats]) -> tuple[str, QueueStats] | None:
    if not queues:
        return None
    name, q = max(queues.items(), key=lambda item: item[1].drops)
    return (name, q) if q.drops else None


def check_interfaces(a: Analysis) -> list[Finding]:
    findings: list[Finding] = []
    uptime = a.system.uptime_s
    for ifc in a.interfaces.values():
        if ifc.kind != "port":
            continue
        name = ifc.name

        for direction, label in ((RX, "RX"), (TX, "TX")):
            dropped = ifc.stat("Dropped", direction)
            packets = ifc.stat("Packets", direction)
            r = ratio(dropped, packets + dropped)
            sev = _grade(r, DROP_RATIO_WARN, DROP_RATIO_CRIT) if dropped >= MIN_COUNT else None
            if not sev:
                continue
            evidence = f"Dropped {label}={dropped:,}, {label} packets={packets:,}"
            if direction == TX and (top := top_drop_queue(a.queues.get(name, {}))):
                qname, q = top
                evidence += f"; top queue {qname} = {pct(ratio(q.drops, dropped))} of drops"
            findings.append(Finding(sev, "Interface drops", name, f"{label} drops {pct(r)}", evidence))

            if direction == TX and ifc.oper_up:
                avg = avg_util_since_boot(ifc, TX, uptime)
                now = ifc.rate("Utilization %", TX)
                if avg is not None and avg < BURST_UTIL_MAX and now < BURST_UTIL_MAX:
                    findings.append(Finding(
                        Severity.INFO, "Microburst suspect", name,
                        "TX drops not explained by sustained load - microbursts, flooded traffic or speed mismatch",
                        f"avg TX util since boot {avg:.3f}%, current {now:.2f}%",
                    ))

        rx_packets = ifc.stat("Packets", RX)
        errors = ifc.stat("Errors", RX)
        r = ratio(errors, rx_packets + errors)
        sev = _grade(r, ERR_RATIO_WARN, ERR_RATIO_CRIT) if errors >= MIN_COUNT else None
        if sev:
            findings.append(Finding(
                sev, "Physical errors", name,
                f"RX errors {pct(r)} - check cable/optic/duplex",
                f"CRC/FCS={ifc.stat('CRC/FCS', RX):,}, runts={ifc.stat('Runts', RX):,}, "
                f"giants={ifc.stat('Giants', RX):,}",
            ))

        util = max(ifc.rate("Utilization %", RX), ifc.rate("Utilization %", TX))
        sev = _grade(util, UTIL_WARN, UTIL_CRIT)
        if sev:
            findings.append(Finding(
                sev, "Utilization", name, f"utilization {util:.1f}% (last rate interval)",
                f"RX {ifc.rate('Utilization %', RX):.1f}%, TX {ifc.rate('Utilization %', TX):.1f}%, "
                f"speed {ifc.speed_mbps} Mb/s",
            ))

        rx_pause = ifc.stat("Pause Frames", RX)
        if rx_pause:
            findings.append(Finding(
                Severity.INFO, "Pause frames", name,
                "peer is sending pause frames (peer-side congestion)", f"RX pause={rx_pause:,}",
            ))

        if ifc.link_transitions >= FLAP_WARN:
            findings.append(Finding(
                Severity.WARNING, "Link flaps", name,
                f"{ifc.link_transitions} link transitions", ifc.description or ifc.type,
            ))
    return findings


def check_extended(a: Analysis) -> list[Finding]:
    findings: list[Finding] = []
    for name, c in a.extended.items():
        in_disc = c.get("Fe If In Discard Packets", 0)
        rx_packets = c.get("RX Packets", 0)
        if in_disc >= DISCARD_MIN and ratio(in_disc, rx_packets) >= DROP_RATIO_WARN:
            findings.append(Finding(
                Severity.INFO, "Ingress discards", name,
                f"ifInDiscards {pct(ratio(in_disc, rx_packets))} (may include VLAN/STP filtered frames)",
                f"Fe If In Discard Packets={in_disc:,}",
            ))
        if mtu := c.get("Dot1d Base Port MTU Exceeded Discards", 0):
            findings.append(Finding(
                Severity.WARNING, "MTU discards", name, "frames dropped for exceeding MTU - check MTU end-to-end",
                f"MTU Exceeded Discards={mtu:,}",
            ))
        if late := c.get("Dot3 Stats Late Collisions", 0):
            findings.append(Finding(
                Severity.WARNING, "Late collisions", name, "late collisions - duplex mismatch or cable too long",
                f"Late Collisions={late:,}",
            ))
        if jab := c.get("Ethernet Stats Jabbers", 0):
            findings.append(Finding(
                Severity.WARNING, "Physical errors", name, "jabber frames - faulty NIC/cable/optic",
                f"Jabbers={jab:,}",
            ))
    return findings


def check_queue_flood(a: Analysis) -> list[Finding]:
    """Near-identical drop counts in one queue on many ports point to flooded (replicated) traffic."""
    by_queue: dict[str, list[tuple[int, str]]] = defaultdict(list)
    for port, queues in a.queues.items():
        for qname, q in queues.items():
            if q.drops >= FLOOD_MIN_DROPS:
                by_queue[qname].append((q.drops, port))

    findings: list[Finding] = []
    for qname, items in sorted(by_queue.items()):
        groups: list[list[tuple[int, str]]] = []
        for drops, port in sorted(items):
            if groups and drops - groups[-1][0][0] <= groups[-1][0][0] * FLOOD_TOLERANCE:
                groups[-1].append((drops, port))
            else:
                groups.append([(drops, port)])
        for group in groups:
            if len(group) < FLOOD_MIN_PORTS:
                continue
            ports = [p for _, p in group]
            findings.append(Finding(
                Severity.WARNING, "Flood drops", qname,
                f"~{group[0][0]:,} drops in {qname} on {len(ports)} ports - flooded "
                "broadcast/multicast/unknown-unicast traffic, not per-port congestion",
                ", ".join(ports),
            ))
    return findings


def check_copp(a: Analysis) -> list[Finding]:
    findings: list[Finding] = []
    uptime = a.system.uptime_s
    for cls in a.copp.values():
        total = cls.passed + cls.dropped
        r = ratio(cls.dropped, total)
        sev = _grade(r, COPP_DROP_WARN, COPP_DROP_CRIT) if cls.dropped >= MIN_COUNT else None
        if not sev:
            continue
        message = f"{pct(r)} dropped by CoPP policer"
        if hint := COPP_HINTS.get(cls.name):
            message += f" - {hint}"
        evidence = f"passed={cls.passed:,}, dropped={cls.dropped:,}, rate={cls.rate_pps} pps"
        if uptime:
            evidence += f", avg {total / uptime:.1f} pps since boot"
        findings.append(Finding(sev, "CoPP drops", cls.name, message, evidence))
    return findings


def transceiver_verdict(x: Transceiver, duplicates: set[str]) -> tuple[str, Severity | None, list[str]]:
    reasons: list[str] = []
    sev: Severity | None = None
    verdict = "OK"

    def raise_to(level: Severity) -> None:
        nonlocal sev
        sev = level if sev is None else max(sev, level)

    if x.serial and x.serial in duplicates:
        is_cable = any(t in x.type.upper() for t in ("DAC", "AOC"))
        reasons.append("duplicate serial number" + (" (could be both ends of one cable)" if is_cable else ""))
        raise_to(Severity.WARNING if is_cable else Severity.CRITICAL)
        verdict = "suspect"
    if not x.serial or not x.product:
        reasons.append("no PN/SN data")
        raise_to(Severity.WARNING)
        verdict = "third-party"
    elif len(x.serial) != HPE_SERIAL_LEN:
        reasons.append(f"SN length {len(x.serial)} (HPE = {HPE_SERIAL_LEN})")
        raise_to(Severity.WARNING)
        verdict = "suspect"
    if x.origin == "third-party":
        vendor = " ".join(v for v in (x.vendor_name, x.vendor_serial) if v)
        reasons.append("third-party module" + (f" ({vendor})" if vendor else ""))
        raise_to(Severity.WARNING)
        verdict = "third-party"
    elif x.origin == "hpe-unsupported-port":
        reasons.append("HPE module not supported in this port")
        raise_to(Severity.WARNING)
        if verdict == "OK":
            verdict = "unsupported"
    elif x.unsupported:
        reasons.append("marked unsupported (*)")
        raise_to(Severity.WARNING)
        if verdict == "OK":
            verdict = "unsupported"

    vendor = normalize_vendor(x.vendor_name)
    eeprom = " ".join(v for v in (x.vendor_name, x.vendor_part) if v)
    if x.origin != "third-party" and x.product and vendor in THIRD_PARTY_VENDORS:
        reasons.append(f"re-coded third-party optic: EEPROM vendor {eeprom}, coded as HPE {x.product}")
        raise_to(Severity.CRITICAL)
        verdict = "re-coded"
    elif x.origin != "third-party" and vendor and vendor not in KNOWN_OEM_VENDORS | THIRD_PARTY_VENDORS:
        reasons.append(f"unknown EEPROM vendor {eeprom} - verify")
        raise_to(Severity.INFO)
    return verdict, sev, reasons


def normalize_vendor(name: str | None) -> str:
    return re.sub(r"\s+", " ", name or "").strip().upper().rstrip(".")


def duplicate_serials(transceivers: dict[str, Transceiver]) -> set[str]:
    # breakout sub-ports (1/1/1:1..4) legitimately share one module serial
    owners: dict[str, set[str]] = defaultdict(set)
    for x in transceivers.values():
        if x.serial:
            owners[x.serial].add(x.port.split(":")[0])
    return {sn for sn, ports in owners.items() if len(ports) > 1}


def check_transceivers(a: Analysis) -> list[Finding]:
    findings: list[Finding] = []
    dups = duplicate_serials(a.transceivers)
    for x in a.transceivers.values():
        _, sev, reasons = transceiver_verdict(x, dups)
        if sev:
            findings.append(Finding(
                sev, "Transceiver", x.port, "; ".join(reasons),
                f"{x.type} PN={x.product or '--'} SN={x.serial or '--'}",
            ))
        if x.alarms:
            findings.append(Finding(
                Severity.WARNING, "Optic alarms", x.port, "DOM alarms present", ", ".join(x.alarms),
            ))
    return findings


POWER_HINTS = {
    ("Rx", "low"): "dirty/damaged fiber, link too long or weak remote Tx",
    ("Rx", "high"): "receiver overload - long-reach optic on short fiber, add attenuator",
    ("Tx", "low"): "local optic degrading",
    ("Tx", "high"): "local optic Tx out of spec",
}


def power_grade(value: float, thresholds: dict[str, float], direction: str) -> tuple[Severity, str] | None:
    """Compare a DOM reading (dBm) with the module's own alarm/warning thresholds."""
    levels = (
        ("low alarm", Severity.CRITICAL),
        ("high alarm", Severity.CRITICAL),
        ("low warning", Severity.WARNING),
        ("high warning", Severity.WARNING),
    )
    for kind, sev in levels:
        limit = thresholds.get(f"{direction} Power {kind}")
        side = kind.split()[0]
        if limit is not None and (value <= limit if side == "low" else value >= limit):
            return sev, (
                f"{direction} power {side} (beyond {kind} {limit:.2f} dBm) - {POWER_HINTS[(direction, side)]}"
            )
    low_warn = thresholds.get(f"{direction} Power low warning")
    if direction == "Rx" and low_warn is not None and value - low_warn < RX_MARGIN_DB:
        return Severity.INFO, f"Rx power only {value - low_warn:.1f} dB above low warning {low_warn:.2f} dBm"
    return None


def check_optics(a: Analysis) -> list[Finding]:
    findings: list[Finding] = []
    for port, dom in a.dom.items():
        if "DAC" in dom.type.upper():
            continue
        ifc = a.interfaces.get(port)
        if ifc and not ifc.admin_up:
            continue
        link_up = ifc.oper_up if ifc else True
        plug = a.pluggables.get(port)
        thresholds = plug.thresholds_dbm if plug else {}
        for lane in dom.lanes:
            obj = port if len(dom.lanes) == 1 else f"{port} lane {lane.lane}"
            for direction, value in (("Rx", lane.rx_dbm), ("Tx", lane.tx_dbm)):
                if value is None:
                    continue
                evidence = f"{direction} {value:.2f} dBm"
                if lane.bias_ma is not None:
                    evidence += f", Tx bias {lane.bias_ma:.2f} mA"
                if value <= NO_LIGHT_DBM:
                    if direction == "Rx":
                        sev = Severity.WARNING if link_up else Severity.INFO
                        msg = "no Rx light - broken/missing fiber or remote optic off"
                        msg += "" if link_up else " (port down)"
                    else:
                        sev, msg = Severity.WARNING, "laser not transmitting - failed optic or Tx disabled"
                    findings.append(Finding(sev, "Optic power", obj, msg, evidence))
                elif graded := power_grade(value, thresholds, direction):
                    findings.append(Finding(graded[0], "Optic power", obj, graded[1], evidence))
    return findings


def analyze(st: ShowTech) -> Analysis:
    a = Analysis(
        showtech=st,
        system=parse_system(st.get("show system")),
        interfaces=parse_interfaces(st.get("show interface")),
        queues=parse_queues(st.get("show interface queues")),
        extended=parse_extended(st.get("show interface extended")),
        copp=parse_copp(st.get("show copp-policy statistics"), st.get("show copp-policy configuration commands")),
        transceivers=parse_transceivers(
            st.get("show interface transceiver"), st.get("show interface transceiver detail")
        ),
        pluggables=parse_pluggables(
            st.get("diag interface transceiver all") + "\n" + st.diagdumps.get("pmd", "")
        ),
        dom=parse_dom(st.get("show interface dom")),
    )
    for port, plug in a.pluggables.items():
        if x := a.transceivers.get(port):
            x.vendor_name = x.vendor_name or plug.info.get("vendor_name") or None
            x.vendor_part = x.vendor_part or plug.info.get("vendor_part_number") or None
            x.vendor_serial = x.vendor_serial or plug.info.get("vendor_serial_number") or None
    a.missing_commands = [c for c in REQUIRED_COMMANDS if c not in st.sections]
    checks = (check_interfaces, check_extended, check_queue_flood, check_copp, check_transceivers, check_optics)
    for check in checks:
        a.findings.extend(check(a))
    a.findings.sort(key=lambda f: (-f.severity, f.category, natural_key(f.obj)))
    return a
