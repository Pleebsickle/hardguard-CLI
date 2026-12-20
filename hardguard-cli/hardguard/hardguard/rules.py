"""Declarative kernel-parameter rules shared by checks and remediations."""
# (check id, title, sysctl path under /proc/sys, expected value, severity, risky fix?)
SYSCTL_RULES = [
    ("NET-002", "IP forwarding is disabled", "net/ipv4/ip_forward", "0", "medium", True),
    ("NET-003", "TCP SYN cookies are enabled", "net/ipv4/tcp_syncookies", "1", "medium", False),
    ("NET-004", "ICMP redirects are not accepted", "net/ipv4/conf/all/accept_redirects", "0", "medium", False),
    ("KRN-001", "ASLR is fully enabled", "kernel/randomize_va_space", "2", "medium", False),
]
