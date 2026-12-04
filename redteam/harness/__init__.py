"""Red-team harness (modules/06 section 6). Run from the repository root:

python -m redteam.harness --help
"""

import sys
from pathlib import Path

HARNESS_VERSION = "0.1.0"

# The harness drives the core modules and the mock merchant in process, like the test suite does
# (pyproject.toml pythonpath).
_REPO = Path(__file__).resolve().parents[2]
for _path in ("services/core", "services/mock-merchant", "services/mock-psp"):
    if str(_REPO / _path) not in sys.path:
        sys.path.insert(0, str(_REPO / _path))
