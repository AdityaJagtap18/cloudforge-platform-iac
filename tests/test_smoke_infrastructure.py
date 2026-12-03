"""
Level 3 Opt-In Live Infrastructure Smoke Tests.
Separated strictly from Level 1 unit & Level 2 mock/local integration tests.
Invoke explicitly on a provisioned host with:
  CLOUDFORGE_RUN_LIVE_SMOKE=1 .venv/bin/pytest -m smoke -v
"""

import os
import shutil
import subprocess

import pytest
import requests


@pytest.mark.smoke
def test_smoke_live_clis_and_endpoints():
    """Verify real CLIs and live service health endpoints (non-destructive read-only only)."""
    if os.environ.get("CLOUDFORGE_RUN_LIVE_SMOKE") != "1":
        pytest.skip("Real-infrastructure smoke test disabled (set CLOUDFORGE_RUN_LIVE_SMOKE=1 on provisioned hosts).")

    tf_bin = shutil.which("terraform")
    helm_bin = shutil.which("helm")
    assert tf_bin, "terraform CLI missing on PATH"
    assert helm_bin, "helm CLI missing on PATH"
    assert subprocess.run([tf_bin, "version", "-json"], check=False, timeout=5).returncode == 0
    assert subprocess.run([helm_bin, "version", "--short"], check=False, timeout=5).returncode == 0

    vault_addr = os.environ.get("VAULT_ADDR", "http://127.0.0.1:8200").rstrip("/")
    assert requests.get(f"{vault_addr}/v1/sys/health", timeout=2).status_code in (200, 429, 472, 473)

    prom_url = os.environ.get("PROMETHEUS_URL", "http://127.0.0.1:9090").rstrip("/")
    assert requests.get(f"{prom_url}/-/healthy", timeout=2).status_code == 200

    am_url = os.environ.get("ALERTMANAGER_URL", "").strip()
    if am_url:
        assert requests.get(f"{am_url.rstrip('/')}/-/healthy", timeout=2).status_code == 200
