"""Parsers for AOS-CX CLI output relevant to drops, congestion and optics."""

from __future__ import annotations

import math
import re
from collections.abc import Iterator
from dataclasses import dataclass, field

RX, TX = 0, 1

_VAL = r"(n/a|-?\d+(?:\.\d+)?)"
_ROW_RE = re.compile(rf"^\s*(?P<name>\S.*?)\s+{_VAL}\s+{_VAL}\s+{_VAL}\s*$")
_IF_HDR_RE = re.compile(r"^(?P<kind>Interface|Aggregate) (?P<name>\S+) is (?P<state>up|down)", re.M)
_SPEED_RE = re.compile(r"^Speed\s*:?\s*(\d+) Mb/s")
_QUEUE_ROW_RE = re.compile(r"^\s*(Q\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*$")
_EXT_HDR_RE = re.compile(r"^Interface (?P<name>\S+)\s*$", re.M)
_EXT_KV_RE = re.compile(r"^(\S.*?)\s{2,}(\d+)\s*$")
_COPP_STAT_RE = re.compile(
    r"^Class: (?P<cls>\S+)\s*\n\s*packets passed\s*:\s*(?P<passed>\d+)\s+"
    r"packets dropped\s*:\s*(?P<dropped>\d+)",
    re.M,
)
_COPP_CFG_RE = re.compile(
    r"^\s*(?:class (?P<cls>\S+)|default-class) priority \d+ rate (?P<rate>\d+) burst (?P<burst>\d+)",
    re.M,
)
_XCVR_ROW_RE = re.compile(r"^(?P<port>\d+/\d+/\d+(?::\d+)?)\s+(?P<rest>\S.*)$")
_XCVR_DETAIL_HDR_RE = re.compile(r"^Transceiver in (?P<port>\S+)\s*$", re.M)
_DETAIL_KV_RE = re.compile(r"^\s*(?P<key>[A-Za-z][A-Za-z ]*?)\s*:\s?(?P<val>.*)$")
_ALARM_RE = re.compile(r"alarm|warning|loss of signal|fault", re.I)
_UPTIME_RE = re.compile(r"(\d+)\s+(week|day|hour|minute|second)s?")
_UPTIME_UNITS = {"week": 604800, "day": 86400, "hour": 3600, "minute": 60, "second": 1}
_PORT_RE = re.compile(r"^\d+/\d+/\d+(?::\d+)?$")
# showtech `diag interface transceiver all` and feature/pmd/diagdump.txt use different block headers
_PLUG_HDR_RE = re.compile(
    r"^(?:Transceiver in|PMD Diag dump for interface) (?P<port>\d+/\d+/\d+(?::\d+)?):?\s*$", re.M
)
_PLUG_KV_RE = re.compile(r"^\s{2,}(?P<key>[a-z_]+)\s*=\s*(?P<val>.*?)\s*$")
_THRESH_RE = re.compile(
    r"^\s*(?P<key>(?:Rx|Tx) Power (?:low|high) (?:alarm|warning)) threshold\s*[:=]\s*(?P<mw>\d+(?:\.\d+)?)",
    re.M,
)

Pair = tuple[float | None, float | None]


def _blocks(text: str, header_re: re.Pattern[str]) -> Iterator[tuple[re.Match[str], str]]:
    matches = list(header_re.finditer(text))
    for i, m in enumerate(matches):
        end = matches[i + 1].start() if i + 1 < len(matches) else len(text)
        yield m, text[m.end() : end]


def _num(value: str) -> float | None:
    return None if value == "n/a" else float(value)


def _missing(value: str | None) -> str | None:
    return None if value in (None, "", "--", "N/A") else value


@dataclass
class Interface:
    name: str
    oper_up: bool
    kind: str = "port"
    admin_up: bool = True
    type: str = ""
    description: str = ""
    speed_mbps: int = 0
    link_transitions: int = 0
    members: list[str] = field(default_factory=list)
    rates: dict[str, Pair] = field(default_factory=dict)
    stats: dict[str, Pair] = field(default_factory=dict)

    def stat(self, name: str, direction: int) -> int:
        value = self.stats.get(name, (None, None))[direction]
        return int(value or 0)

    def rate(self, name: str, direction: int) -> float:
        return self.rates.get(name, (None, None))[direction] or 0.0


def parse_interfaces(text: str) -> dict[str, Interface]:
    """Parse `show interface`."""
    result: dict[str, Interface] = {}
    for m, body in _blocks(text, _IF_HDR_RE):
        name = m.group("name")
        if m.group("kind") == "Aggregate":
            kind = "lag"
        else:
            kind = "port" if "/" in name else "other"
        ifc = Interface(name=name, oper_up=m.group("state") == "up", kind=kind)
        table: dict[str, Pair] | None = None
        for line in body.splitlines():
            s = line.strip()
            if s.startswith("Admin state is"):
                ifc.admin_up = s.endswith("up")
            elif s.startswith("Link transitions:"):
                ifc.link_transitions = int(s.split(":", 1)[1])
            elif s.startswith("Description"):
                ifc.description = s.split(":", 1)[1].strip()
            elif s.startswith("Type "):
                ifc.type = s[5:].strip()
            elif s.startswith("Aggregated-interfaces"):
                ifc.members = s.split(":", 1)[1].split()
            elif speed := _SPEED_RE.match(s):
                ifc.speed_mbps = int(speed.group(1))
            elif s.startswith("Rate ") and "RX" in s:
                table = ifc.rates
            elif s.startswith("Statistic ") and "RX" in s:
                table = ifc.stats
            elif table is not None and (row := _ROW_RE.match(line)):
                table[row.group("name")] = (_num(row.group(2)), _num(row.group(3)))
        result[name] = ifc
    return result


@dataclass
class QueueStats:
    tx_bytes: int
    tx_packets: int
    drops: int


def parse_queues(text: str) -> dict[str, dict[str, QueueStats]]:
    """Parse `show interface queues`."""
    result: dict[str, dict[str, QueueStats]] = {}
    for m, body in _blocks(text, _IF_HDR_RE):
        queues: dict[str, QueueStats] = {}
        for line in body.splitlines():
            if row := _QUEUE_ROW_RE.match(line):
                queues[row.group(1)] = QueueStats(*(int(row.group(i)) for i in (2, 3, 4)))
        result[m.group("name")] = queues
    return result


def parse_extended(text: str) -> dict[str, dict[str, int]]:
    """Parse `show interface extended` into {port: {counter: value}}."""
    result: dict[str, dict[str, int]] = {}
    for m, body in _blocks(text, _EXT_HDR_RE):
        counters: dict[str, int] = {}
        for line in body.splitlines():
            if kv := _EXT_KV_RE.match(line):
                counters[kv.group(1)] = int(kv.group(2))
        result[m.group("name")] = counters
    return result


@dataclass
class CoppClass:
    name: str
    passed: int
    dropped: int
    rate_pps: int | None = None
    burst: int | None = None


def parse_copp(stats_text: str, config_text: str = "") -> dict[str, CoppClass]:
    """Parse `show copp-policy statistics` + `show copp-policy configuration commands`."""
    result = {
        m.group("cls"): CoppClass(m.group("cls"), int(m.group("passed")), int(m.group("dropped")))
        for m in _COPP_STAT_RE.finditer(stats_text)
    }
    for m in _COPP_CFG_RE.finditer(config_text):
        # statistics call the default class "default", the config calls it "default-class"
        cls = result.get(m.group("cls") or "default")
        if cls:
            cls.rate_pps, cls.burst = int(m.group("rate")), int(m.group("burst"))
    return result


@dataclass
class Transceiver:
    port: str
    type: str
    product: str | None = None
    serial: str | None = None
    part: str | None = None
    unsupported: bool = False
    status: str = ""
    vendor_name: str | None = None
    vendor_part: str | None = None
    vendor_serial: str | None = None
    alarms: list[str] = field(default_factory=list)

    @property
    def origin(self) -> str:
        s = self.status.lower()
        if "third-party" in s:
            return "third-party"
        if "hpe" in s and "not fully supported" in s:
            return "hpe-unsupported-port"
        if "hpe" in s:
            return "hpe"
        return "unknown"


def parse_transceivers(table_text: str, detail_text: str = "") -> dict[str, Transceiver]:
    """Parse `show interface transceiver` and optionally `... transceiver detail`."""
    result: dict[str, Transceiver] = {}
    for line in table_text.splitlines():
        row = _XCVR_ROW_RE.match(line)
        if not row:
            continue
        cols = row.group("rest").split() + [None, None, None]
        xcvr_type = cols[0]
        result[row.group("port")] = Transceiver(
            port=row.group("port"),
            type=xcvr_type.rstrip("*"),
            product=_missing(cols[1]),
            serial=_missing(cols[2]),
            part=_missing(cols[3]),
            unsupported=xcvr_type.endswith("*"),
        )

    for m, body in _blocks(detail_text, _XCVR_DETAIL_HDR_RE):
        xcvr = result.get(m.group("port"))
        if xcvr is None:
            continue
        in_alarms = False
        for line in body.splitlines():
            if line.strip().startswith("Recent Alarms"):
                in_alarms = True
                continue
            if in_alarms:
                if _ALARM_RE.search(line):
                    xcvr.alarms.append(line.strip())
                continue
            kv = _DETAIL_KV_RE.match(line)
            if not kv:
                continue
            key, val = kv.group("key"), kv.group("val").strip()
            if key == "Transceiver Status":
                xcvr.status = val
            elif key == "Vendor name":
                xcvr.vendor_name = _missing(val)
            elif key == "Vendor Part Number":
                xcvr.vendor_part = _missing(val)
            elif key == "Vendor Serial number":
                xcvr.vendor_serial = _missing(val)
    return result


def mw_to_dbm(mw: float) -> float:
    return 10 * math.log10(mw) if mw > 0 else float("-inf")


@dataclass
class Pluggable:
    """EEPROM data and DOM thresholds from `diag interface transceiver all` or the pmd diag-dump."""

    port: str
    info: dict[str, str] = field(default_factory=dict)
    thresholds_dbm: dict[str, float] = field(default_factory=dict)


def parse_pluggables(text: str) -> dict[str, Pluggable]:
    result: dict[str, Pluggable] = {}
    for m, body in _blocks(text, _PLUG_HDR_RE):
        plug = result.setdefault(m.group("port"), Pluggable(m.group("port")))
        for line in body.splitlines():
            if kv := _PLUG_KV_RE.match(line):
                plug.info.setdefault(kv.group("key"), kv.group("val"))
        for t in _THRESH_RE.finditer(body):
            plug.thresholds_dbm.setdefault(t.group("key"), mw_to_dbm(float(t.group("mw"))))
    return result


@dataclass
class DomLane:
    lane: str
    bias_ma: float | None
    rx_dbm: float | None
    tx_dbm: float | None


@dataclass
class Dom:
    port: str
    type: str
    lanes: list[DomLane] = field(default_factory=list)


def _dom_value(value: str) -> float | None:
    try:
        return float(value)
    except ValueError:
        return None


def parse_dom(text: str) -> dict[str, Dom]:
    """Parse the `show interface dom` table; multi-lane optics continue on lines without a port."""
    result: dict[str, Dom] = {}
    current: Dom | None = None
    for raw in text.splitlines():
        line = raw.split()
        if not line:
            continue
        if _PORT_RE.match(line[0]) and len(line) in (7, 8):
            current = Dom(line[0], line[1].rstrip("*"))
            result[current.port] = current
            values = line[2:]
        elif current and len(line) == 6 and line[0].isdigit():
            values = line
        else:
            continue
        lane = values[0] if len(values) == 6 else "1"
        bias, rx, tx = values[-3:]
        current.lanes.append(DomLane(lane, _dom_value(bias), _dom_value(rx), _dom_value(tx)))
    return result


@dataclass
class SystemInfo:
    hostname: str = ""
    product: str = ""
    serial: str = ""
    version: str = ""
    uptime_text: str = ""
    uptime_s: int | None = None


def parse_uptime(text: str) -> int | None:
    parts = _UPTIME_RE.findall(text)
    return sum(int(n) * _UPTIME_UNITS[u] for n, u in parts) if parts else None


def parse_system(text: str) -> SystemInfo:
    """Parse `show system`."""
    info = SystemInfo()
    fields = {
        "Hostname": "hostname",
        "Product Name": "product",
        "Chassis Serial Nbr": "serial",
        "ArubaOS-CX Version": "version",
        "Up Time": "uptime_text",
    }
    for line in text.splitlines():
        key, sep, val = line.partition(":")
        attr = fields.get(key.strip())
        if sep and attr:
            setattr(info, attr, val.strip())
    info.uptime_s = parse_uptime(info.uptime_text)
    return info
