"""Create a deliberately insecure fake filesystem for safe demos/screenshots.

    python3 scripts/make_demo_root.py demo_root
    python3 -m hardguard audit --root demo_root
    python3 -m hardguard fix --root demo_root --apply
"""
import os
import sys
from pathlib import Path

root = Path(sys.argv[1] if len(sys.argv) > 1 else "demo_root")
files = {
    "etc/ssh/sshd_config": "Port 22\nPermitRootLogin yes\nPasswordAuthentication yes\nMaxAuthTries 6\nPermitEmptyPasswords yes\n",
    "etc/shadow": "root:$6$abc:19000:0:99999:7:::\ntest::19000:0:99999:7:::\n",
    "etc/passwd": "root:x:0:0:root:/root:/bin/bash\ntoor:x:0:0::/home/toor:/bin/sh\n",
    "etc/login.defs": "PASS_MAX_DAYS 99999\n",
    "etc/os-release": 'PRETTY_NAME="Demo Linux (fake root)"\n',
    "etc/badconf": "world writable\n",
    "proc/sys/net/ipv4/ip_forward": "1\n",
    "proc/sys/net/ipv4/tcp_syncookies": "0\n",
    "proc/sys/net/ipv4/conf/all/accept_redirects": "1\n",
    "proc/sys/kernel/randomize_va_space": "0\n",
}
for rel, content in files.items():
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content)
os.chmod(root / "etc/shadow", 0o644)
os.chmod(root / "etc/passwd", 0o666)
os.chmod(root / "etc/badconf", 0o666)
print(f"Demo root created at {root}")
