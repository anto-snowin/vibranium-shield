from pathlib import Path

import pytest

from vibranium_shield.scanner import collect

ROOT = Path(__file__).parent.parent


@pytest.fixture
def insecure() -> dict[str, str]:
    return collect(ROOT / "examples" / "insecure")[0]
