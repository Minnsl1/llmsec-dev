from unittest.mock import patch

import pytest

from ollama_scan.modules import infra_scan

REAL_HOSTNAME_CHECK = infra_scan._check_hostname_consistency


@pytest.fixture(autouse=True)
def _no_live_loopback_probes(monkeypatch):
    """
    Unit tests must not send requests to whatever is listening on this machine,
    and must see the same output encoding on every platform.
    """
    monkeypatch.setenv("OLLAMA_SCAN_ASCII", "0")
    with patch.object(infra_scan, "_check_hostname_consistency", return_value=None):
        yield
