"""Execution context. `root` lets the tool audit a mounted/fake filesystem."""
import subprocess
from pathlib import Path


class Context:
    def __init__(self, root="/", backup_dir=None):
        self.root = Path(root).resolve()
        self.is_live = str(self.root) == "/"
        self.backup_dir = Path(backup_dir) if backup_dir else self.p("/var/lib/hardguard/backups")

    def p(self, path):
        return self.root / str(path).lstrip("/")

    def display(self, path):
        try:
            return "/" + str(Path(path).relative_to(self.root))
        except ValueError:
            return str(path)

    def read(self, path):
        try:
            return self.p(path).read_text(errors="replace")
        except OSError:
            return None

    def run(self, cmd, timeout=10):
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
            return r.returncode, r.stdout + r.stderr
        except (OSError, subprocess.TimeoutExpired):
            return None, ""
