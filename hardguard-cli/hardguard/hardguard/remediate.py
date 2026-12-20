"""Reversible remediations: every change is backed up first and can be rolled back."""
import json
import os
import shutil
import time
from dataclasses import dataclass
from pathlib import Path

from .rules import SYSCTL_RULES


class Backup:
    """One backup set per `fix --apply` run, stored with a JSON manifest."""

    def __init__(self, ctx):
        self.ctx = ctx
        self.id = time.strftime("%Y%m%d-%H%M%S")
        self.dir = ctx.backup_dir / self.id
        self.entries = []

    def save(self, path, copy=True):
        path = Path(path)
        if any(e["path"] == str(path) for e in self.entries):
            return
        self.dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        entry = {"path": str(path), "existed": path.exists()}
        if entry["existed"]:
            st = path.stat()
            entry.update(mode=st.st_mode & 0o7777, uid=st.st_uid, gid=st.st_gid)
            if copy:  # sensitive files (e.g. shadow) only get metadata saved
                dest = f"{len(self.entries)}_{path.name}"
                shutil.copy2(path, self.dir / dest)
                entry["copy"] = dest
        self.entries.append(entry)
        manifest = {"id": self.id, "created": time.strftime("%Y-%m-%d %H:%M:%S"),
                    "root": str(self.ctx.root), "entries": self.entries, "rolled_back": False}
        (self.dir / "manifest.json").write_text(json.dumps(manifest, indent=2))


def list_backups(ctx):
    if not ctx.backup_dir.exists():
        return []
    return sorted(d.name for d in ctx.backup_dir.iterdir() if (d / "manifest.json").exists())


def rollback(ctx, backup_id=None):
    ids = list_backups(ctx)
    if not ids:
        raise RuntimeError("no backups found")
    backup_id = backup_id or ids[-1]
    bdir = ctx.backup_dir / backup_id
    mf = bdir / "manifest.json"
    if not mf.exists():
        raise RuntimeError(f"backup {backup_id} not found")
    manifest = json.loads(mf.read_text())
    restored = []
    for e in reversed(manifest["entries"]):
        p = Path(e["path"])
        if not e["existed"]:
            if p.exists():
                p.unlink()
        else:
            if "copy" in e:
                shutil.copy2(bdir / e["copy"], p)
            os.chmod(p, e["mode"])
            try:
                os.chown(p, e["uid"], e["gid"])
            except (PermissionError, AttributeError):
                pass
        restored.append(e["path"])
    manifest["rolled_back"] = True
    mf.write_text(json.dumps(manifest, indent=2))
    if ctx.is_live and any(r.endswith("99-hardguard.conf") for r in restored):
        ctx.run(["sysctl", "--system"])
    return backup_id, restored


# ---------------------------------------------------------------- fixes
@dataclass
class Fix:
    description: str
    fn: object
    risky: bool = False


def _set_sshd(ctx, bk, key, value):
    path = ctx.p("/etc/ssh/sshd_config")
    bk.save(path)
    original = path.read_text()
    out, in_match = [], False
    for line in original.splitlines():
        s = line.strip()
        tok = s.split(None, 1)[0].lower() if s and not s.startswith("#") else ""
        if tok == "match":
            in_match = True
        if not in_match and tok == key.lower():
            out.append("# disabled by HardGuard: " + line)
        else:
            out.append(line)
    # first value wins in sshd, so the new directive goes at the very top
    path.write_text(f"{key} {value}  # set by HardGuard\n" + "\n".join(out) + "\n")
    if ctx.is_live and shutil.which("sshd"):
        rc, msg = ctx.run(["sshd", "-t"])
        if rc != 0:
            path.write_text(original)  # never leave a broken config behind
            raise RuntimeError("sshd -t rejected the new config; change reverted: " + msg.strip())
    return f"set '{key} {value}' (reload sshd to apply: systemctl reload sshd)"


def _chmod(path, mode):
    def fn(ctx, bk):
        p = ctx.p(path)
        bk.save(p, copy=False)
        os.chmod(p, mode)
        return f"chmod {mode:04o} {path}"
    return fn


def _sysctl(key, value):
    def fn(ctx, bk):
        conf = ctx.p("/etc/sysctl.d/99-hardguard.conf")
        bk.save(conf)
        lines = {}
        if conf.exists():
            for l in conf.read_text().splitlines():
                if "=" in l and not l.strip().startswith("#"):
                    k, v = l.split("=", 1)
                    lines[k.strip()] = v.strip()
        dotted = key.replace("/", ".")
        lines[dotted] = value
        conf.parent.mkdir(parents=True, exist_ok=True)
        conf.write_text("# managed by HardGuard\n" + "".join(f"{k} = {v}\n" for k, v in lines.items()))
        if ctx.is_live:
            ctx.run(["sysctl", "-w", f"{dotted}={value}"])
        return f"{dotted} = {value} (persisted in 99-hardguard.conf)"
    return fn


FIXES = {
    "SSH-001": Fix("Set 'PermitRootLogin no'", lambda c, b: _set_sshd(c, b, "PermitRootLogin", "no")),
    "SSH-002": Fix("Set 'PasswordAuthentication no' (can lock you out without SSH keys)",
                   lambda c, b: _set_sshd(c, b, "PasswordAuthentication", "no"), risky=True),
    "SSH-003": Fix("Set 'MaxAuthTries 4'", lambda c, b: _set_sshd(c, b, "MaxAuthTries", "4")),
    "SSH-004": Fix("Set 'PermitEmptyPasswords no'", lambda c, b: _set_sshd(c, b, "PermitEmptyPasswords", "no")),
    "FS-001": Fix("chmod 640 /etc/shadow", _chmod("/etc/shadow", 0o640)),
    "FS-002": Fix("chmod 644 /etc/passwd", _chmod("/etc/passwd", 0o644)),
}
for _id, _t, _key, _want, _s, _risky in SYSCTL_RULES:
    FIXES[_id] = Fix(f"Set {_key.replace('/', '.')} = {_want}", _sysctl(_key, _want), risky=_risky)
