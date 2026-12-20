# HardGuard-CLI

Lightweight, dependency-free (Python 3.8+) Linux hardening auditor with reversible fixes.

```bash
sudo python3 -m hardguard audit                 # run checks, write reports/ (JSON + Markdown)
sudo python3 -m hardguard fix                   # dry run: show what would change
sudo python3 -m hardguard fix --apply           # apply safe fixes, with automatic backup
sudo python3 -m hardguard fix --apply --include-risky   # also lock-out-prone fixes
sudo python3 -m hardguard rollback --list
sudo python3 -m hardguard rollback              # undo the latest run (or --id <id>)
```

Safe demo (no root needed, nothing real is touched):

```bash
python3 scripts/make_demo_root.py demo_root
python3 -m hardguard audit --root demo_root
python3 -m hardguard fix --root demo_root --apply
python3 -m hardguard rollback --root demo_root
```

Tests: `pip install pytest && pytest`

Backups live in `/var/lib/hardguard/backups/<timestamp>/` with a `manifest.json`.
Files such as `/etc/shadow` only have their permissions recorded, never copied.
