"""Bounded, allowlisted diagnostics only; no scanning."""
import platform
import re
import subprocess

ALLOWED_HOSTS = ("example.com", "1.1.1.1")

# "time=6.944 ms" (macOS/Linux), "time=12ms" or "time<1ms" (Windows)
_RTT_RE = re.compile(r"time[=<]\s*(\d+(?:\.\d+)?)\s*ms", re.IGNORECASE)
# "0.0% packet loss" (macOS/Linux)
_LOSS_UNIX_RE = re.compile(r"(\d+(?:\.\d+)?)%\s+packet loss", re.IGNORECASE)
# "Lost = 0 (0% loss)" (Windows)
_LOSS_WIN_RE = re.compile(r"\((\d+(?:\.\d+)?)%\s+loss\)", re.IGNORECASE)
# "4 packets transmitted, 4 packets received" / "4 received" (macOS/Linux)
_COUNTS_UNIX_RE = re.compile(r"(\d+)\s+packets transmitted,\s+(\d+)\s+(?:packets\s+)?received",
                             re.IGNORECASE)
# "Sent = 4, Received = 4" (Windows)
_COUNTS_WIN_RE = re.compile(r"Sent\s*=\s*(\d+),\s*Received\s*=\s*(\d+)", re.IGNORECASE)

_IPV4_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
_HOP_LINE_RE = re.compile(r"^\s*(\d+)\s+(.*)$")
_HOP_RTT_RE = re.compile(r"<?\s*(\d+(?:\.\d+)?)\s*ms", re.IGNORECASE)


def _validate_host(host: str) -> None:
    if host not in ALLOWED_HOSTS:
        raise ValueError(f"Target not allowed: {host}")


def _rtt_stats(rtt_ms: list) -> dict:
    """Return min/avg/max RTT in ms, or None values when there are no samples."""
    if not rtt_ms:
        return {"rtt_min_ms": None, "rtt_avg_ms": None, "rtt_max_ms": None}
    return {
        "rtt_min_ms": min(rtt_ms),
        "rtt_avg_ms": round(sum(rtt_ms) / len(rtt_ms), 3),
        "rtt_max_ms": max(rtt_ms),
    }


def parse_ping_output(text: str, expected_count: int | None = None) -> dict:
    """Extract RTT samples, sent/received counts and loss % from ping output.

    Works with macOS/Linux and Windows (English) output. Missing or malformed
    output never raises: unknown values are returned as None.
    """
    text = text or ""
    rtt_ms = [float(value) for value in _RTT_RE.findall(text)]

    sent = received = None
    counts = _COUNTS_UNIX_RE.search(text) or _COUNTS_WIN_RE.search(text)
    if counts:
        sent, received = int(counts.group(1)), int(counts.group(2))

    loss = None
    loss_match = _LOSS_UNIX_RE.search(text) or _LOSS_WIN_RE.search(text)
    if loss_match:
        loss = float(loss_match.group(1))
    elif sent:
        loss = round(100 * (sent - received) / sent, 1)
    elif expected_count:
        # No summary line (e.g. interrupted output): derive from replies seen.
        loss = round(100 * (expected_count - len(rtt_ms)) / expected_count, 1)

    return {"rtt_ms": rtt_ms, "packets_sent": sent, "packets_received": received,
            "packet_loss_pct": loss, **_rtt_stats(rtt_ms)}


def ping(host: str, count: int = 4) -> dict:
    """Run 1-4 pings and parse RTT samples, packet loss and min/avg/max RTT."""
    _validate_host(host)
    if not 1 <= count <= 4:
        raise ValueError("count must be 1..4")
    flag = "-n" if platform.system() == "Windows" else "-c"
    try:
        result = subprocess.run(
            ["ping", flag, str(count), host], capture_output=True,
            text=True, errors="replace", timeout=25, check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"target": host, "command": "ping", "error": str(exc),
                "rtt_ms": [], "packets_sent": None, "packets_received": None,
                "packet_loss_pct": None, **_rtt_stats([])}

    parsed = parse_ping_output(result.stdout, expected_count=count)
    if not result.stdout.strip():
        # e.g. "cannot resolve example.com": nothing was sent, loss is unknown.
        parsed["packet_loss_pct"] = None
    return {"target": host, "command": "ping", "exit_code": result.returncode,
            "raw_output": result.stdout[-12000:], "error": result.stderr[-2000:],
            **parsed}


def parse_traceroute_output(text: str) -> list:
    """Turn traceroute (macOS/Linux) or tracert (Windows) output into hop dicts.

    Each hop: {"hop": int, "address": str | None, "rtt_ms": [float],
    "timeout": bool}. A hop with no reply ("*") is kept with timeout=True.
    Header/footer lines are ignored.
    """
    hops = []
    for line in (text or "").splitlines():
        match = _HOP_LINE_RE.match(line)
        if not match:
            continue
        hop_number, rest = int(match.group(1)), match.group(2)
        address_match = _IPV4_RE.search(rest)
        rtt_ms = [float(value) for value in _HOP_RTT_RE.findall(rest)]
        no_reply = not rtt_ms and ("*" in rest or "timed out" in rest.lower())
        if not rtt_ms and not address_match and not no_reply:
            continue  # not a hop line
        hops.append({
            "hop": hop_number,
            "address": address_match.group(1) if address_match else None,
            "rtt_ms": rtt_ms,
            "timeout": no_reply,
        })
    return hops


def traceroute(host: str) -> dict:
    """Run a bounded trace and parse hop number, address, RTT and timeouts."""
    _validate_host(host)
    windows = platform.system() == "Windows"
    cmd = (["tracert", "-d", "-h", "12", "-w", "1000", host] if windows
           else ["traceroute", "-n", "-m", "12", "-w", "1", "-q", "1", host])
    try:
        result = subprocess.run(cmd, capture_output=True, text=True,
                                errors="replace", timeout=65, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"target": host, "command": "traceroute", "error": str(exc), "hops": []}
    return {"target": host, "command": "traceroute", "exit_code": result.returncode,
            "raw_output": result.stdout[-18000:], "error": result.stderr[-2000:],
            "hops": parse_traceroute_output(result.stdout)}
