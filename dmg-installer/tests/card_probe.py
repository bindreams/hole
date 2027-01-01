"""Ask a web server for a page out of one network interface, whatever the routes say, and print what came of it.

A program of its own so that it runs as the person. `curl --interface` would not do: on macOS it sets the connection's
source address alone, and the route, into the tunnel, still decides where it goes. `IP_BOUND_IF` ties it to the
interface.

Usage: `card_probe.py <interface> <IPv4 address> <port> <seconds>`. It prints one JSON object: whether the connection
was made as `connected`, and the first line of the answer as `answer`, `null` with the socket's `error` when none came.
`seconds` bounds each step.
"""

import json
import socket
import sys

# XNU's `netinet/in.h`; Python has no name for it.
IP_BOUND_IF = 25


def main() -> None:
    interface, address, port, seconds = sys.argv[1], sys.argv[2], int(sys.argv[3]), float(sys.argv[4])
    connected, answer, error = False, None, None
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.setsockopt(socket.IPPROTO_IP, IP_BOUND_IF, socket.if_nametoindex(interface))
        s.settimeout(seconds)
        try:
            s.connect((address, port))
            connected = True
            s.sendall(f"GET / HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\n\r\n".encode())
            answer = s.makefile("rb").readline().decode("latin-1").strip() or None
        except OSError as e:
            error = f"{type(e).__name__}: {e}"
    print(json.dumps({"connected": connected, "answer": answer, "error": error}))


if __name__ == "__main__":
    main()
