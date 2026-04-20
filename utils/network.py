import socket
import struct
import ipaddress
from typing import List


def get_local_ip() -> str:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"


def cidr_to_hosts(cidr: str) -> List[str]:
    try:
        network = ipaddress.IPv4Network(cidr, strict=False)
        return [str(h) for h in network.hosts()]
    except ValueError:
        return []


def is_port_open(host: str, port: int, timeout: float = 1.0) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except (socket.timeout, ConnectionRefusedError, OSError):
        return False


def resolve_hostname(hostname: str) -> str:
    try:
        return socket.gethostbyname(hostname)
    except socket.gaierror:
        return ""


def get_banner(host: str, port: int, timeout: float = 2.0) -> str:
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.settimeout(timeout)
            banner = s.recv(1024).decode("utf-8", errors="ignore").strip()
            return banner
    except Exception:
        return ""


def encode_dns_label(data: str) -> List[str]:
    """Split data into DNS-label-sized chunks (max 63 chars)."""
    return [data[i:i+63] for i in range(0, len(data), 63)]
