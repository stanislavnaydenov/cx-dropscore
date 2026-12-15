from pathlib import Path

import pytest

from cx_dropscore.checks import analyze
from cx_dropscore.showtech import load_showtech

SAMPLE = Path(__file__).parent / "fixtures" / "showtech_sample.txt"


@pytest.fixture(scope="session")
def sample_path():
    return SAMPLE


@pytest.fixture(scope="session")
def showtech():
    return load_showtech(SAMPLE)


@pytest.fixture(scope="session")
def analysis(showtech):
    return analyze(showtech)
