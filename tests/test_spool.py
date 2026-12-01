"""TRUST N10 (Projective #660): deploy/encrypted-spool.sh, run in a privileged Linux container, which has
the VM's kernel features (loop devices, dm-crypt, discard). The claims are tests/spool_check.sh's."""

import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.integration

ROOT = Path(__file__).resolve().parent.parent
IMAGE = "alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f"
# Ubuntu's mirrors are plain HTTP; Alpine's answer over HTTPS. The VM's own packages are the same tools.
PACKAGES = "bash cryptsetup device-mapper e2fsprogs e2fsprogs-extra util-linux util-linux-misc setpriv coreutils grep"


def test_the_encrypted_spool_does_what_it_says():
    if not shutil.which("docker"):
        pytest.skip("Docker is not available")
    script = (
        "sed -i 's#^http:#https:#' /etc/apk/repositories"
        f" && apk add -q --no-progress {PACKAGES} >/dev/null"
        " && bash /src/tests/spool_check.sh"
    )
    result = subprocess.run(
        ["docker", "run", "--rm", "--privileged", "-v", f"{ROOT}:/src:ro", IMAGE, "sh", "-c", script],
        capture_output=True,
        encoding="utf-8",
        timeout=600,
    )
    assert result.returncode == 0, (result.stdout + result.stderr)[-3000:]
    assert "spool-check: ok" in result.stdout
