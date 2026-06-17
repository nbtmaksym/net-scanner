"""
Network Scanner - core scanning logic
Author: github.com/nbtmaksym
"""

import socket
import ipaddress
import subprocess
import concurrent.futures
import platform
import time
from dataclasses import dataclass, field
from typing import Optional

# Common ports with service names
COMMON_PORTS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    135: "RPC",
    139: "NetBIOS",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5900: "VNC",
    6379: "Redis",
    8080: "HTTP-Alt",
    8443: "HTTPS-Alt",
    27017: "MongoDB",
}


@dataclass
class PortResult:
    port: int
    state: str  # "open" | "closed" | "filtered"
    service: str
    banner: Optional[str] = None


@dataclass
class HostResult:
    ip: str
    hostname: Optional[str] = None
    is_alive: bool = False
    ping_ms: Optional[float] = None
    open_ports: list = field(default_factory=list)
    scan_time: float = 0.0


def ping_host(ip: str, timeout: float = 1.0) -> tuple[bool, Optional[float]]:
    """Ping a host. Returns (is_alive, response_time_ms)."""
    param = "-n" if platform.system().lower() == "windows" else "-c"
    wait_param = "-w" if platform.system().lower() == "windows" else "-W"
    wait_val = "1000" if platform.system().lower() == "windows" else "1"

    try:
        start = time.time()
        result = subprocess.run(
            ["ping", param, "1", wait_param, wait_val, str(ip)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=timeout + 0.5,
        )
        elapsed = (time.time() - start) * 1000
        if result.returncode == 0:
            return True, round(elapsed, 1)
    except Exception:
        pass
    return False, None


def resolve_hostname(ip: str) -> Optional[str]:
    """Try reverse DNS lookup."""
    try:
        hostname = socket.gethostbyaddr(str(ip))[0]
        return hostname
    except Exception:
        return None


def grab_banner(ip: str, port: int, timeout: float = 2.0) -> Optional[str]:
    """Try to grab service banner."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect((str(ip), port))
            s.send(b"HEAD / HTTP/1.0\r\n\r\n")
            banner = s.recv(1024).decode("utf-8", errors="ignore").strip()
            first_line = banner.split("\n")[0][:80]
            return first_line if first_line else None
    except Exception:
        return None


def scan_port(ip: str, port: int, timeout: float = 1.0) -> PortResult:
    """Scan a single port. Returns PortResult."""
    service = COMMON_PORTS.get(port, "unknown")
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            result = s.connect_ex((str(ip), port))
            if result == 0:
                banner = grab_banner(ip, port) if port in (21, 22, 25, 80, 443, 8080) else None
                return PortResult(port=port, state="open", service=service, banner=banner)
            else:
                return PortResult(port=port, state="closed", service=service)
    except socket.timeout:
        return PortResult(port=port, state="filtered", service=service)
    except Exception:
        return PortResult(port=port, state="filtered", service=service)


def scan_host(
    ip: str,
    ports: list[int],
    port_timeout: float = 1.0,
    max_workers: int = 50,
) -> HostResult:
    """Full scan of a single host."""
    start = time.time()
    result = HostResult(ip=str(ip))

    # Ping
    alive, ping_ms = ping_host(ip)
    result.is_alive = alive
    result.ping_ms = ping_ms

    if alive:
        # Hostname
        result.hostname = resolve_hostname(ip)

        # Port scan (threaded)
        with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as ex:
            futures = {ex.submit(scan_port, ip, p, port_timeout): p for p in ports}
            for future in concurrent.futures.as_completed(futures):
                pr = future.result()
                if pr.state == "open":
                    result.open_ports.append(pr)

        result.open_ports.sort(key=lambda p: p.port)

    result.scan_time = round(time.time() - start, 2)
    return result


def scan_network(
    network: str,
    ports: list[int],
    max_hosts: int = 254,
    host_workers: int = 20,
    port_timeout: float = 1.0,
    progress_callback=None,
) -> list[HostResult]:
    """
    Scan an entire subnet.
    progress_callback(current, total, host_result) called after each host.
    """
    try:
        net = ipaddress.ip_network(network, strict=False)
    except ValueError as e:
        raise ValueError(f"Invalid network: {e}")

    hosts = list(net.hosts())[:max_hosts]
    total = len(hosts)
    results = []

    with concurrent.futures.ThreadPoolExecutor(max_workers=host_workers) as ex:
        future_to_ip = {
            ex.submit(scan_host, str(ip), ports, port_timeout): str(ip)
            for ip in hosts
        }
        done = 0
        for future in concurrent.futures.as_completed(future_to_ip):
            done += 1
            result = future.result()
            results.append(result)
            if progress_callback:
                progress_callback(done, total, result)

    results.sort(key=lambda r: ipaddress.ip_address(r.ip))
    return results


def get_local_ip() -> str:
    """Get local machine IP."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            return s.getsockname()[0]
    except Exception:
        return "127.0.0.1"


def get_default_network() -> str:
    """Guess the local subnet."""
    ip = get_local_ip()
    parts = ip.split(".")
    if len(parts) == 4:
        return f"{parts[0]}.{parts[1]}.{parts[2]}.0/24"
    return "192.168.1.0/24"
