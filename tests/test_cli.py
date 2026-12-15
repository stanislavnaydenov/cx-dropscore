import pytest

from cx_dropscore.cli import main


def test_cli_writes_report(sample_path, tmp_path, capsys):
    out = tmp_path / "report.md"
    assert main([str(sample_path), "-o", str(out)]) == 0
    text = out.read_text()
    assert text.startswith("# cx-dropscore report - LAB-ACCESS-01")
    for heading in ("## Findings", "## Egress queue drops", "## CoPP", "## Transceivers"):
        assert heading in text
    assert "Report written" in capsys.readouterr().err


def test_cli_accepts_directory(sample_path, tmp_path, capsys):
    (tmp_path / "showtech.txt").write_text(sample_path.read_text())
    assert main([str(tmp_path)]) == 0
    assert "LAB-ACCESS-01" in capsys.readouterr().out


def test_cli_missing_file(tmp_path):
    with pytest.raises(SystemExit):
        main([str(tmp_path / "nope.txt")])
