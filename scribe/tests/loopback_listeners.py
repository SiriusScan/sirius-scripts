"""Loopback fixtures that observe both transports at the selected port."""

from contextlib import contextmanager
import errno
import socket
from socketserver import TCPServer


@contextmanager
def paired_loopback_listeners(handler, server_class=TCPServer):
    # TCP and UDP allocate ephemeral ports independently.
    for _ in range(16):
        with server_class(("127.0.0.1", 0), handler) as server, \
                socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            try:
                udp.bind(server.server_address)
            except OSError as error:
                if error.errno != errno.EADDRINUSE:
                    raise
                continue
            yield server, udp
            return
    raise RuntimeError("Could not bind a loopback TCP and UDP listener on the same port")
