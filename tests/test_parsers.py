from cx_dropscore.parsers import (
    RX,
    TX,
    parse_copp,
    parse_dom,
    parse_extended,
    parse_interfaces,
    parse_pluggables,
    parse_queues,
    parse_system,
    parse_transceivers,
    parse_uptime,
)


def test_showtech_sections(showtech):
    assert showtech.executed_on == "Mon Jan 05 10:00:00 2026"
    assert "show interface" in showtech.sections
    assert "[End] Feature" not in showtech.get("show system")


def test_already_executed_section_is_ignored(showtech):
    assert "1/1/49" in showtech.get("show interface transceiver")


def test_parse_interfaces(showtech):
    ifs = parse_interfaces(showtech.get("show interface"))
    p1 = ifs["1/1/1"]
    assert not p1.oper_up and p1.admin_up
    assert p1.link_transitions == 120
    assert p1.stat("Dropped", TX) == 20000000
    assert p1.stat("CRC/FCS", RX) == 4000
    assert p1.stats["CRC/FCS"][TX] is None

    p4 = ifs["1/1/4"]
    assert p4.speed_mbps == 1000
    assert p4.rate("Utilization %", RX) == 95.12
    assert p4.description == "Fileserver"

    assert ifs["lag1"].kind == "lag"
    assert ifs["lag1"].members == ["1/1/49", "1/1/50"]
    assert ifs["lag1"].speed_mbps == 20000
    assert ifs["vlan1"].kind == "other"


def test_parse_queues(showtech):
    q = parse_queues(showtech.get("show interface queues"))
    assert q["1/1/3"]["Q2"].drops == 19210000
    assert sum(x.drops for x in q["1/1/1"].values()) == 20000000


def test_parse_extended(showtech):
    ext = parse_extended(showtech.get("show interface extended"))
    assert ext["1/1/1"]["Fe If In Discard Packets"] == 4000
    assert ext["1/1/3"]["Dot3 Stats Late Collisions"] == 37


def test_parse_copp_maps_default_class(showtech):
    copp = parse_copp(
        showtech.get("show copp-policy statistics"),
        showtech.get("show copp-policy configuration commands"),
    )
    assert copp["arp-broadcast"].dropped == 150000000
    assert copp["arp-broadcast"].rate_pps == 1250
    assert copp["default"].rate_pps == 4225


def test_parse_transceivers(showtech):
    x = parse_transceivers(
        showtech.get("show interface transceiver"),
        showtech.get("show interface transceiver detail"),
    )
    assert x["1/1/49"].origin == "hpe"
    tp = x["1/1/51"]
    assert tp.unsupported and tp.type == "1G-SX"
    assert tp.serial is None and tp.product is None
    assert tp.origin == "third-party"
    assert tp.vendor_name == "FakeOptics"
    assert tp.alarms == ["Rx Power low alarm", "Rx loss of signal"]


def test_parse_system(showtech):
    s = parse_system(showtech.get("show system"))
    assert s.hostname == "LAB-ACCESS-01"
    assert s.uptime_s == 20 * 604800 + 3 * 86400 + 4 * 3600 + 10 * 60


def test_parse_uptime_variants():
    assert parse_uptime("1 day, 1 hour, 1 minute") == 86400 + 3600 + 60
    assert parse_uptime("") is None


def test_parse_dom_single_and_multi_lane(showtech):
    dom = parse_dom(showtech.get("show interface dom"))
    assert dom["1/1/49"].lanes[0].rx_dbm == -3.50
    assert dom["1/1/51"].type == "1G-SX"
    assert [lane.lane for lane in dom["1/1/53"].lanes] == ["1", "2", "3", "4"]
    assert dom["1/1/53"].lanes[2].rx_dbm == -40.0
    assert dom["1/1/55"].lanes[0].rx_dbm is None


def test_parse_dom_minus_inf():
    dom = parse_dom("1/1/48    10G-LR                   23.96     3.30    23.84     -inf    -2.41 ")
    assert dom["1/1/48"].lanes[0].rx_dbm == float("-inf")


def test_diagdump_loaded_next_to_showtech(showtech):
    assert "pmd" in showtech.diagdumps


def test_parse_pluggables_from_showtech_diag(showtech):
    plugs = parse_pluggables(showtech.get("diag interface transceiver all"))
    assert plugs["1/1/52"].info["vendor_name"] == "FLEXOPTIX"
    assert plugs["1/1/52"].info["proprietary_product_number"] == "J9150D"
    assert round(plugs["1/1/49"].thresholds_dbm["Rx Power low warning"], 2) == -13.30


def test_parse_pluggables_from_pmd_diagdump(showtech):
    plugs = parse_pluggables(showtech.diagdumps["pmd"])
    assert plugs["1/1/50"].info["vendor_name"] == "FS"
    assert "module state" not in plugs["1/1/50"].info
    assert round(plugs["1/1/50"].thresholds_dbm["Tx Power high alarm"], 2) == 5.00
