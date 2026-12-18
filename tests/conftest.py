from pathlib import Path

import pytest

from parser import parse_eml

SAMPLES = Path(__file__).parent.parent / "samples"


@pytest.fixture
def load_sample():
    def _load(name: str):
        return parse_eml((SAMPLES / name).read_bytes())

    return _load
