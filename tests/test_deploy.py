"""TRUST N10 (Projective #660): where clamd spools, in development and on the VM, agrees everywhere it is
written down: clamd.conf, compose.yaml, compose.vm.yaml, the spool script and its systemd unit."""

import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
BASE = yaml.safe_load((ROOT / "compose.yaml").read_text(encoding="utf-8"))
VM = yaml.safe_load((ROOT / "compose.vm.yaml").read_text(encoding="utf-8"))
SCRIPT = (ROOT / "deploy" / "encrypted-spool.sh").read_bytes()
UNIT = (ROOT / "deploy" / "projective-safety-spool.service").read_text(encoding="utf-8")


def _mib(limit: str) -> int:
    number, unit = re.fullmatch(r"(\d+)([mg])", limit).groups()
    return int(number) * (1024 if unit == "g" else 1)


def _default(name: str) -> str:
    return re.search(rf'^{name}="\$\{{{name}:-([^}}]+)\}}"$', SCRIPT.decode(), re.M).group(1)


def test_clamd_spools_on_the_spool_volume_and_keeps_only_its_socket_in_tmp():
    conf = (ROOT / "clamav" / "clamd.conf").read_text()
    assert re.search(r"^TemporaryDirectory /spool$", conf, re.M)
    assert re.search(r"^LocalSocket /tmp/clamd\.sock$", conf, re.M)
    clamav = BASE["services"]["clamav"]
    assert "clamd_spool:/spool" in clamav["volumes"]
    assert clamav["tmpfs"] == ["/tmp:size=64m"]  # noqa: S108 (compose's value, not a path we write)


def test_development_spools_in_ram_owned_by_clamd():
    opts = BASE["volumes"]["clamd_spool"]["driver_opts"]
    assert (opts["type"], opts["device"]) == ("tmpfs", "tmpfs")
    assert {"uid=100", "gid=101", "mode=0700"} <= set(opts["o"].split(","))
    assert _default("SPOOL_OWNER") == "100:101"  # the script hands the VM's spool to the same user


def test_the_vm_binds_the_encrypted_mount_and_fits_8_gib():
    opts = VM["volumes"]["clamd_spool"]["driver_opts"]
    assert opts == {"type": "none", "device": _default("SPOOL_MOUNT"), "o": "bind"}
    caps = {name: svc.get("mem_limit") for name, svc in BASE["services"].items() if svc.get("mem_limit")}
    caps.update({name: svc["mem_limit"] for name, svc in VM["services"].items() if "mem_limit" in svc})
    assert caps["clamav"] == "3072m"
    assert sum(_mib(c) for c in caps.values()) <= 8192  # Decision #580: the VM's whole 8 GiB, no more


def test_the_key_comes_from_urandom_and_is_never_written_down():
    text = SCRIPT.decode()
    assert b"\r" not in SCRIPT  # a bash script with CRLF fails on the VM
    assert text.startswith("#!/usr/bin/env bash\n") and "set -euo pipefail" in text
    assert "--type plain --cipher aes-xts-plain64 --key-size 512" in text
    assert "--key-file /dev/urandom" in text
    assert "--allow-discards" in text and "mount -o discard," in text
    # Nothing is redirected into a file but the dirname/backing-file plumbing: no key file, no `>` at all.
    assert not re.search(r"(?<![|&<])>(?!/dev/null|&2)", text.replace("2>/dev/null", ""))


def test_the_bare_mount_point_is_made_immutable_before_anything_mounts_on_it():
    text = SCRIPT.decode()
    assert text.index('chattr +i "$SPOOL_MOUNT"') < text.index("mount -o discard")
    assert "fallocate -l" in text and 'rm -f "$SPOOL_IMAGE"' in text  # a fresh backing file each boot


def test_the_unit_runs_before_docker_and_tears_down_on_stop():
    assert re.search(r"^Before=docker\.service$", UNIT, re.M)
    assert re.search(r"^ExecStart=\S+/deploy/encrypted-spool\.sh start$", UNIT, re.M)
    assert re.search(r"^ExecStop=\S+/deploy/encrypted-spool\.sh stop$", UNIT, re.M)
    assert re.search(r"^RemainAfterExit=yes$", UNIT, re.M)
