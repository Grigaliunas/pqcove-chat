from __future__ import annotations

import socket


def suggest_local_ip() -> str:
    """Return the local IPv4 address the OS would use for the default route."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect(("192.0.2.1", 9))
            host = sock.getsockname()[0]
            if isinstance(host, str) and host:
                return host
    except OSError:
        pass
    try:
        return socket.gethostbyname(socket.gethostname())
    except OSError:
        return "127.0.0.1"
