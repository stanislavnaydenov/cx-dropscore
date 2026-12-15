from cx_dropscore.checks import Severity, power_grade, transceiver_verdict
from cx_dropscore.parsers import Transceiver


def _find(analysis, category, obj):
    return [f for f in analysis.findings if f.category == category and f.obj == obj]


def test_tx_drops_critical_with_top_queue(analysis):
    (f,) = _find(analysis, "Interface drops", "1/1/1")
    assert f.severity is Severity.CRITICAL
    assert "Q2" in f.evidence


def test_physical_errors(analysis):
    (f,) = _find(analysis, "Physical errors", "1/1/1")
    assert f.severity is Severity.CRITICAL
    assert "CRC/FCS=4,000" in f.evidence
    # 1 CRC in 3 billion packets is noise
    assert not _find(analysis, "Physical errors", "1/1/49")


def test_microburst_only_on_low_utilization_port(analysis):
    assert _find(analysis, "Microburst suspect", "1/1/3")
    assert not _find(analysis, "Microburst suspect", "1/1/4")
    # down port: no speed, no verdict
    assert not _find(analysis, "Microburst suspect", "1/1/1")


def test_high_utilization(analysis):
    (f,) = _find(analysis, "Utilization", "1/1/4")
    assert f.severity is Severity.CRITICAL


def test_link_flaps_and_pause(analysis):
    assert _find(analysis, "Link flaps", "1/1/1")
    assert _find(analysis, "Pause frames", "1/1/3")


def test_extended_counters(analysis):
    # 4,000 of 50M packets is below threshold
    assert not _find(analysis, "Ingress discards", "1/1/1")
    assert _find(analysis, "Ingress discards", "1/1/3")
    assert _find(analysis, "MTU discards", "1/1/3")
    assert _find(analysis, "Late collisions", "1/1/3")


def test_flood_drops_detected_across_ports(analysis):
    (f,) = _find(analysis, "Flood drops", "Q2")
    assert f.evidence == "1/1/1, 1/1/3, 1/1/4"


def test_copp(analysis):
    (arp,) = _find(analysis, "CoPP drops", "arp-broadcast")
    assert arp.severity is Severity.CRITICAL
    (default,) = _find(analysis, "CoPP drops", "default")
    assert default.severity is Severity.WARNING
    assert not _find(analysis, "CoPP drops", "manageability")


def test_transceivers(analysis):
    assert not _find(analysis, "Transceiver", "1/1/49")
    (third,) = _find(analysis, "Transceiver", "1/1/51")
    assert "third-party module (FakeOptics FO1234567890)" in third.message
    (sn_len,) = _find(analysis, "Transceiver", "1/1/52")
    assert "SN length 11" in sn_len.message
    (dup,) = _find(analysis, "Transceiver", "1/1/53")
    assert dup.severity is Severity.CRITICAL
    assert _find(analysis, "Optic alarms", "1/1/51")


def test_findings_sorted_by_severity(analysis):
    severities = [f.severity for f in analysis.findings]
    assert severities == sorted(severities, reverse=True)


def test_no_missing_commands(analysis):
    assert analysis.missing_commands == []


def test_recoded_optic_from_showtech_diag(analysis):
    (f,) = _find(analysis, "Transceiver", "1/1/52")
    assert f.severity is Severity.CRITICAL
    assert "re-coded third-party optic: EEPROM vendor FLEXOPTIX P.8596.10, coded as HPE J9150D" in f.message


def test_recoded_optic_with_valid_serial_from_pmd(analysis):
    # 10-char SN passes the length rule; only the EEPROM vendor reveals it
    (f,) = _find(analysis, "Transceiver", "1/1/50")
    assert f.severity is Severity.CRITICAL
    assert "EEPROM vendor FS" in f.message
    assert "SN length" not in f.message


def test_unknown_eeprom_vendor_is_info():
    x = Transceiver(port="1/1/1", type="10G-SR", product="J9150D", serial="CN00TEST09",
                    status="An HPE pluggable module that is supported in this interface",
                    vendor_name="Acme Optics")
    verdict, sev, reasons = transceiver_verdict(x, set())
    assert (verdict, sev) == ("OK", Severity.INFO)
    assert reasons == ["unknown EEPROM vendor Acme Optics - verify"]


def test_known_oem_vendor_normalized():
    x = Transceiver(port="1/1/1", type="10G-SR", product="J9150D", serial="CN00TEST09",
                    vendor_name="FINISAR CORP.  ")
    assert transceiver_verdict(x, set()) == ("OK", None, [])


def test_rx_power_below_low_warning(analysis):
    (f,) = _find(analysis, "Optic power", "1/1/52")
    assert f.severity is Severity.WARNING
    assert f.message.startswith("Rx power low")


def test_rx_power_marginal(analysis):
    (f,) = _find(analysis, "Optic power", "1/1/50")
    assert f.severity is Severity.INFO
    assert "1.1 dB above low warning" in f.message


def test_no_light_and_laser_off_per_lane(analysis):
    (rx,) = _find(analysis, "Optic power", "1/1/53 lane 3")
    assert rx.message.startswith("no Rx light")
    (tx,) = _find(analysis, "Optic power", "1/1/54 lane 1")
    assert tx.message.startswith("laser not transmitting")
    assert "Tx bias 0.00 mA" in tx.evidence


def test_dac_and_healthy_optics_not_flagged(analysis):
    assert not _find(analysis, "Optic power", "1/1/49")
    assert not _find(analysis, "Optic power", "1/1/55")


def test_power_grade_high_alarm():
    th = {"Rx Power high alarm": 5.0, "Rx Power high warning": 2.0}
    sev, msg = power_grade(6.0, th, "Rx")
    assert sev is Severity.CRITICAL and "receiver overload" in msg
    assert power_grade(0.0, th, "Rx") is None
