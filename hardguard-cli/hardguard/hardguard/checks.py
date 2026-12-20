"""Security checks. Each check returns (status, detail)."""
import glob
import os
import stat
from pathlib import Path

from .models import Result
from .rules import SYSCTL_RULES

CHECKS = []


def check(id, title, severity, advice):
    def deco(fn):
        CHECKS.append(dict(id=id, title=title, severity=severity, advice=advice, fn=fn))
        return fn
    return deco


def run_all(ctx):
    results = []
    for c in CHECKS:
        try:
            status, detail = c["fn"](ctx)
        except Exception as exc:  # a broken check must never crash the audit
            status, detail = "SKIP", f"check error: {exc}"
        results.append(Result(c["id"], c["title"], c["severity"], status, detail, c["advice"]))
    return results


# ---------------------------------------------------------------- SSH
SSH_DEFAULTS = {
    "permitrootlogin": "prohibit-password",
    "passwordauthentication": "yes",
    "maxauthtries": "6",
    "permitemptypasswords": "no",
}


def sshd_options(ctx):
    """Effective sshd options (first value wins; Match blocks ignored). None if no sshd_config."""
    main = ctx.p("/etc/ssh/sshd_config")
    if not main.exists():
        return None
    opts = {}

    def parse(path, depth=0):
        try:
            lines = path.read_text(errors="replace").splitlines()
        except OSError:
            return
        for line in lines:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split(None, 1)
            key = parts[0].lower()
            val = parts[1].split("#", 1)[0].strip().strip('"') if len(parts) > 1 else ""
            if key == "match":
                break
            if key == "include" and depth < 5:
                for pat in val.split():
                    pat = pat if pat.startswith("/") else "/etc/ssh/" + pat
                    for f in sorted(glob.glob(str(ctx.p(pat)))):
                        parse(Path(f), depth + 1)
            else:
                opts.setdefault(key, val)

    parse(main)
    return opts


def _ssh(ctx, key):
    opts = sshd_options(ctx)
    if opts is None:
        return None
    return opts.get(key, SSH_DEFAULTS[key]).lower()


@check("SSH-001", "SSH root login is disabled", "high",
       "Set 'PermitRootLogin no' in /etc/ssh/sshd_config.")
def ssh_root(ctx):
    v = _ssh(ctx, "permitrootlogin")
    if v is None:
        return "SKIP", "sshd_config not found (OpenSSH server not installed?)"
    if v == "no":
        return "PASS", "PermitRootLogin no"
    if v in ("prohibit-password", "without-password"):
        return "WARN", f"PermitRootLogin {v} (key-based root login still allowed)"
    return "FAIL", f"PermitRootLogin {v}"


@check("SSH-002", "SSH password authentication is disabled", "high",
       "Set 'PasswordAuthentication no' (make sure key login works first!).")
def ssh_pass(ctx):
    v = _ssh(ctx, "passwordauthentication")
    if v is None:
        return "SKIP", "sshd_config not found"
    return ("PASS" if v == "no" else "FAIL"), f"PasswordAuthentication {v}"


@check("SSH-003", "SSH MaxAuthTries is 4 or less", "low",
       "Set 'MaxAuthTries 4' in /etc/ssh/sshd_config.")
def ssh_tries(ctx):
    v = _ssh(ctx, "maxauthtries")
    if v is None:
        return "SKIP", "sshd_config not found"
    ok = v.isdigit() and int(v) <= 4
    return ("PASS" if ok else "FAIL"), f"MaxAuthTries {v}"


@check("SSH-004", "SSH empty passwords are rejected", "high",
       "Set 'PermitEmptyPasswords no' in /etc/ssh/sshd_config.")
def ssh_empty(ctx):
    v = _ssh(ctx, "permitemptypasswords")
    if v is None:
        return "SKIP", "sshd_config not found"
    return ("PASS" if v == "no" else "FAIL"), f"PermitEmptyPasswords {v}"


# ---------------------------------------------------------------- accounts
@check("AUTH-001", "No accounts have an empty password", "high",
       "Lock or set a password: 'passwd -l <user>'.")
def empty_pw(ctx):
    data = ctx.read("/etc/shadow")
    if data is None:
        return "SKIP", "cannot read /etc/shadow (run as root)"
    bad = [l.split(":")[0] for l in data.splitlines()
           if l.count(":") >= 2 and l.split(":")[1] == ""]
    return ("FAIL", "empty password: " + ", ".join(bad)) if bad else ("PASS", "none found")


@check("AUTH-002", "Only root has UID 0", "high",
       "Remove or change the UID of other UID-0 accounts.")
def uid0(ctx):
    data = ctx.read("/etc/passwd")
    if data is None:
        return "SKIP", "cannot read /etc/passwd"
    extra = [l.split(":")[0] for l in data.splitlines()
             if l.count(":") >= 3 and l.split(":")[2] == "0" and l.split(":")[0] != "root"]
    return ("FAIL", "extra UID 0: " + ", ".join(extra)) if extra else ("PASS", "only root")


@check("AUTH-003", "Password maximum age is 365 days or less", "low",
       "Set 'PASS_MAX_DAYS 365' in /etc/login.defs.")
def pass_age(ctx):
    data = ctx.read("/etc/login.defs")
    if data is None:
        return "SKIP", "/etc/login.defs not found"
    val = None
    for line in data.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0] == "PASS_MAX_DAYS":
            val = parts[1]
    if val is None:
        return "FAIL", "PASS_MAX_DAYS not set (default: never expires)"
    return ("PASS" if val.isdigit() and int(val) <= 365 else "FAIL"), f"PASS_MAX_DAYS {val}"


# ---------------------------------------------------------------- filesystem
def _mode(ctx, path):
    try:
        return stat.S_IMODE(ctx.p(path).stat().st_mode)
    except OSError:
        return None


@check("FS-001", "/etc/shadow is not accessible by others", "high",
       "Run 'chmod 640 /etc/shadow'.")
def shadow_perms(ctx):
    m = _mode(ctx, "/etc/shadow")
    if m is None:
        return "SKIP", "/etc/shadow not found"
    return ("PASS" if m & ~0o640 == 0 else "FAIL"), f"mode {m:04o} (max allowed 0640)"


@check("FS-002", "/etc/passwd is not writable by group/others", "medium",
       "Run 'chmod 644 /etc/passwd'.")
def passwd_perms(ctx):
    m = _mode(ctx, "/etc/passwd")
    if m is None:
        return "SKIP", "/etc/passwd not found"
    return ("PASS" if m & ~0o644 == 0 else "FAIL"), f"mode {m:04o} (max allowed 0644)"


@check("FS-003", "No world-writable files in /etc", "medium",
       "Remove the write bit for others: 'chmod o-w <file>'.")
def world_writable(ctx):
    found = []
    for dp, _dn, fns in os.walk(ctx.p("/etc")):
        for f in fns:
            fp = os.path.join(dp, f)
            try:
                st = os.lstat(fp)
            except OSError:
                continue
            if stat.S_ISREG(st.st_mode) and st.st_mode & 0o002:
                found.append(ctx.display(fp))
    if found:
        more = f" (+{len(found) - 5} more)" if len(found) > 5 else ""
        return "FAIL", ", ".join(found[:5]) + more
    return "PASS", "none found"


# ---------------------------------------------------------------- network / system
@check("NET-001", "A host firewall is active", "high",
       "Enable one: 'ufw enable' (Debian/Ubuntu) or 'systemctl enable --now firewalld'.")
def firewall(ctx):
    if not ctx.is_live:
        return "SKIP", "needs a live host (--root /)"
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        return "SKIP", "run as root to inspect the firewall"
    rc, out = ctx.run(["ufw", "status"])
    if rc == 0 and "Status: active" in out:
        return "PASS", "ufw active"
    rc, out = ctx.run(["firewall-cmd", "--state"])
    if rc == 0 and "running" in out:
        return "PASS", "firewalld running"
    rc, out = ctx.run(["nft", "list", "ruleset"])
    if rc == 0 and "hook input" in out:
        return "PASS", "nftables ruleset with input hook present"
    rc, out = ctx.run(["iptables", "-S"])
    if rc == 0 and any(l.startswith("-A") for l in out.splitlines()):
        return "PASS", "iptables rules present"
    return "FAIL", "no active firewall detected"


@check("SYS-001", "Automatic security updates are enabled", "medium",
       "Install and enable unattended-upgrades (Debian/Ubuntu) or dnf-automatic (RHEL/Fedora).")
def auto_updates(ctx):
    apt = ctx.read("/etc/apt/apt.conf.d/20auto-upgrades")
    if apt is not None:
        ok = 'Unattended-Upgrade "1"' in apt
        return ("PASS" if ok else "FAIL"), "unattended-upgrades " + ("enabled" if ok else "not enabled")
    if ctx.p("/etc/dnf/automatic.conf").exists():
        return "WARN", "dnf-automatic installed; verify its timer is enabled"
    return "FAIL", "no automatic update mechanism found"


def _make_sysctl(key, want):
    def fn(ctx):
        raw = ctx.read("/proc/sys/" + key)
        if raw is None:
            return "SKIP", f"{key} not readable"
        val = raw.strip()
        return ("PASS" if val == want else "FAIL"), f"{key.replace('/', '.')} = {val} (expected {want})"
    return fn


for _id, _title, _key, _want, _sev, _risky in SYSCTL_RULES:
    check(_id, _title, _sev, f"Set {_key.replace('/', '.')} = {_want} in /etc/sysctl.d/99-hardguard.conf")(
        _make_sysctl(_key, _want))
