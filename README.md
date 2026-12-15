# cx-dropscore

Drop, congestion and transceiver report from Aruba AOS-CX `show tech` / support files.

## What it checks

| Area | Source command | Findings |
|---|---|---|
| Interface drops / errors | `show interface` | RX/TX drop %, CRC/runts/giants, utilization, pause frames, link flaps |
| Egress queues | `show interface queues` | Top dropping queue, identical drops on many ports (flooded traffic) |
| Extended counters | `show interface extended` | ifInDiscards, MTU discards, late collisions, jabbers |
| CoPP | `show copp-policy statistics` + config | Drop % per class, avg pps since boot vs policer rate |
| Transceivers | `show interface transceiver [detail]` | Third-party / unsupported, missing PN/SN, SN length != 10, duplicate SN, DOM alarms |
| EEPROM | `diag interface transceiver all`, `feature/pmd/diagdump.txt` | Third-party optic re-coded as HPE (EEPROM vendor e.g. FLEXOPTIX, FS), unknown vendor |
| Optic power | `show interface dom` + module thresholds | Rx/Tx beyond alarm/warning thresholds, low Rx margin, no Rx light, laser off (per lane) |

Heuristics:
- TX drops with low average utilization -> microbursts, flooded traffic or speed mismatch.
- Near-identical drop counts in the same queue on many ports -> flooded (replicated) traffic, not per-port congestion.

Counters are cumulative since boot or last clear - a single show tech gives averages, not current rates.

## Usage

```bash
python3 -m venv ~/.venvs/cx-dropscore
source ~/.venvs/cx-dropscore/bin/activate
pip install -e ".[dev]"

cx-dropscore /path/to/support-files/            # directory containing showtech.txt
cx-dropscore /path/to/showtech.txt -o report.md
```

## Development

```bash
pytest -q
```

Never commit real customer data. Put bundles in `samples/` and reports in `reports/` (both git-ignored).
Test fixtures in `tests/fixtures/` must be synthetic or fully sanitized.
