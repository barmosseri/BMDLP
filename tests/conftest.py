"""Keep the host's deployment settings out of the test run.

Configuration is loaded once at import time and BMDLP_* (or legacy AIDLP_*) environment
variables override config.yaml. A machine that also runs the proxy (for
example with BMDLP_PROXY__HOST=0.0.0.0 and trusted networks) otherwise made
the tests exercise that deployment instead of the defaults they assert on.
"""
import os

for _name in [n for n in os.environ if n.upper().startswith(("BMDLP", "AIDLP_", "DIDLP_"))]:
    del os.environ[_name]
