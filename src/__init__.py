"""bmdlp -- a DLP proxy for traffic bound for LLM endpoints."""

import os as _os
from importlib.metadata import PackageNotFoundError, version as _installed_version

# The platform was renamed from AIDLP to BMDLP. Variables set under the old
# AIDLP_* / DIDLP_* names (for example machine-wide by setup_network.ps1)
# still apply, unless the BMDLP_* name is set too.
LEGACY_ENV_ADOPTED: list[str] = []
for _old in [n for n in _os.environ if n.upper().startswith(("AIDLP_", "DIDLP_"))]:
    _new = "BMDLP_" + _old[6:]
    if _new not in _os.environ:
        _os.environ[_new] = _os.environ[_old]
        LEGACY_ENV_ADOPTED.append(_old)

# Single source of truth for the running contract version. Prefer the
# installed distribution metadata; fall back to this literal, which the
# container needs because the image copies src/ without installing the
# package. tests/test_version.py asserts the two never drift apart.
__version__ = "4.0.3"

try:  # pragma: no cover - depends on how the package was installed
    __version__ = _installed_version("bmdlp")
except PackageNotFoundError:
    pass
