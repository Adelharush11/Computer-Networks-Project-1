"""Local host discovery (no network scanning).

Only the computer's own configuration is read (ifconfig/route on macOS,
ipconfig on Windows, ip on Linux). No packets are sent to other hosts.
"""
import platform
import re
import socket
import subprocess

_IPV4_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")


def _run(cmd: list) -> str:
    """Run a local read-only command and return its stdout ('' on failure)."""
    try:
        result = subprocess.run(cmd, capture_output=True, text=True,
                                errors="replace", timeout=10, check=False)
        return result.stdout
    except (OSError, subprocess.TimeoutExpired):
        return ""


def find_active_ipv4() -> str | None:
    """Return the IPv4 address of the interface used to reach the Internet.

    connect() on a UDP socket only asks the OS which local address it would
    use for that destination; no packet is actually sent.
    """
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect(("1.1.1.1", 80))
            address = sock.getsockname()[0]
            if not address.startswith("127."):
                return address
    except OSError:
        pass
    try:
        address = socket.gethostbyname(socket.gethostname())
        if not address.startswith("127."):
            return address
    except OSError:
        pass
    return None


def hex_netmask_to_dotted(value: str) -> str | None:
    """Convert a macOS netmask like '0xffffff00' to '255.255.255.0'."""
    try:
        number = int(value, 16)
    except ValueError:
        return None
    return ".".join(str((number >> shift) & 0xFF) for shift in (24, 16, 8, 0))


def parse_ifconfig_netmask(text: str, ipv4: str) -> str | None:
    """Find the netmask on the 'inet <ipv4> netmask ...' line of ifconfig output."""
    pattern = re.compile(r"inet\s+(?:addr:)?" + re.escape(ipv4) +
                         r"\s+.*?netmask\s+(\S+)", re.IGNORECASE)
    match = pattern.search(text or "")
    if not match:
        return None
    mask = match.group(1)
    return hex_netmask_to_dotted(mask) if mask.lower().startswith("0x") else mask


def parse_route_gateway(text: str) -> str | None:
    """Read 'gateway: x.x.x.x' (macOS route) or 'default via x.x.x.x' (Linux ip route)."""
    match = re.search(r"gateway:\s*(\d{1,3}(?:\.\d{1,3}){3})", text or "")
    if not match:
        match = re.search(r"default\s+via\s+(\d{1,3}(?:\.\d{1,3}){3})", text or "")
    return match.group(1) if match else None


def parse_route_interface(text: str) -> str | None:
    """Read 'interface: en0' (macOS route) or 'dev wlan0' (Linux ip route)."""
    match = re.search(r"interface:\s*(\S+)", text or "")
    if not match:
        match = re.search(r"\bdev\s+(\S+)", text or "")
    return match.group(1) if match else None


def parse_windows_ipconfig(text: str, ipv4: str) -> dict:
    """Find subnet mask and default gateway in the ipconfig block that holds ipv4."""
    result = {"subnet_mask": None, "default_gateway": None}
    lines = (text or "").splitlines()
    start = next((i for i, line in enumerate(lines)
                  if "IPv4" in line and ipv4 in line), None)
    if start is None:
        return result
    for index in range(start + 1, len(lines)):
        line = lines[index]
        if line and not line.startswith(" "):
            break  # next adapter section
        if "Subnet Mask" in line and result["subnet_mask"] is None:
            found = _IPV4_RE.search(line)
            result["subnet_mask"] = found.group(1) if found else None
        if "Default Gateway" in line:
            # The IPv4 gateway may be on this line or the next (after an IPv6 one).
            for candidate in lines[index:index + 3]:
                found = _IPV4_RE.search(candidate)
                if found:
                    result["default_gateway"] = found.group(1)
                    break
            break
    return result


def host_summary() -> dict:
    """Return hostname, OS, active IPv4, subnet mask, default gateway and interface.

    Any value that cannot be determined is None; this function never raises.
    """
    system = platform.system()
    ipv4 = find_active_ipv4()
    subnet_mask = default_gateway = interface = None

    if system == "Windows":
        if ipv4:
            info = parse_windows_ipconfig(_run(["ipconfig"]), ipv4)
            subnet_mask, default_gateway = info["subnet_mask"], info["default_gateway"]
    elif system == "Darwin":
        route_text = _run(["route", "-n", "get", "default"])
        default_gateway = parse_route_gateway(route_text)
        interface = parse_route_interface(route_text)
        if ipv4:
            subnet_mask = parse_ifconfig_netmask(_run(["ifconfig"]), ipv4)
    else:
        route_text = _run(["ip", "route", "show", "default"])
        default_gateway = parse_route_gateway(route_text)
        interface = parse_route_interface(route_text)
        if ipv4:
            subnet_mask = (parse_ifconfig_netmask(_run(["ifconfig"]), ipv4)
                           or parse_ifconfig_netmask(_run(["ip", "-4", "addr"]), ipv4))

    return {
        "hostname": socket.gethostname(),
        "os": system,
        "ipv4": ipv4,
        "subnet_mask": subnet_mask,
        "default_gateway": default_gateway,
        "interface": interface,
    }
