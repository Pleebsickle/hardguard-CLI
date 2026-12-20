import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from hardguard.checks import run_all  # noqa: E402
from hardguard.context import Context  # noqa: E402
from hardguard.models import compute_score  # noqa: E402
from hardguard.remediate import FIXES, Backup, rollback  # noqa: E402


@pytest.fixture
def demo(tmp_path):
    root = tmp_path / "root"
    subprocess.run([sys.executable, str(ROOT / "scripts/make_demo_root.py"), str(root)], check=True)
    return Context(str(root))


def status(results, cid):
    return next(r.status for r in results if r.id == cid)


def test_insecure_host_fails(demo):
    res = run_all(demo)
    for cid in ("SSH-001", "SSH-002", "AUTH-001", "AUTH-002", "FS-001", "FS-003", "NET-003"):
        assert status(res, cid) == "FAIL", cid
    assert compute_score(res) < 30


def test_fix_then_rollback(demo):
    cfg = demo.p("/etc/ssh/sshd_config")
    original = cfg.read_text()
    bk = Backup(demo)
    for cid in ("SSH-001", "FS-001", "NET-003"):
        FIXES[cid].fn(demo, bk)
    res = run_all(demo)
    assert status(res, "SSH-001") == "PASS"
    assert status(res, "FS-001") == "PASS"
    rollback(demo, bk.id)
    assert cfg.read_text() == original
    assert status(run_all(demo), "FS-001") == "FAIL"
    assert not demo.p("/etc/sysctl.d/99-hardguard.conf").exists()


def test_first_match_wins_and_match_block_ignored(tmp_path):
    root = tmp_path / "r"
    (root / "etc/ssh").mkdir(parents=True)
    (root / "etc/ssh/sshd_config").write_text(
        "PermitRootLogin no\nPermitRootLogin yes\nMatch User bob\n  PasswordAuthentication yes\n")
    res = run_all(Context(str(root)))
    assert status(res, "SSH-001") == "PASS"
