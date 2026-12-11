"""Render synthetic English pages with an installed CUPS jobs.cgi."""

import os
import struct
import subprocess
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

CGI = Path(os.environ.get("CUPS_JOBS_CGI", "/usr/libexec/cups/cgi-bin/jobs.cgi"))
DATADIR = Path("/usr/share/cups")
PRIVATE = b"private-cups-jobs-fixture-"
JOB_ID = 98427013


def attribute(tag, name, value):
    name = name.encode("ascii")
    return bytes([tag]) + struct.pack(">H", len(name)) + name + struct.pack(">H", len(value)) + value


class JobsBackend(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_):
        pass

    def do_POST(self):
        request = self.rfile.read(int(self.headers["Content-Length"]))
        self.server.requests.append((self.path, request[2:4]))
        if self.path != "/" or request[2:4] != b"\x00\x0a":  # IPP Get-Jobs
            self.send_error(400)
            return
        reply = request[:2] + struct.pack(">H", self.server.ipp_status) + request[4:8] + b"\x01"
        reply += attribute(0x47, "attributes-charset", b"utf-8")
        reply += attribute(0x48, "attributes-natural-language", b"en")
        for index, state in enumerate(self.server.states):
            # Separate each synthetic job group and supply the attributes used by jobs.tmpl.
            queue = b"ipp://localhost/printers/" + PRIVATE + b"queue"
            reply += b"\x02" + attribute(0x21, "job-id", struct.pack(">i", JOB_ID + index))
            reply += attribute(0x45, "job-printer-uri", queue)
            reply += attribute(0x42, "job-name", PRIVATE + b"title <print>")
            reply += attribute(0x42, "job-originating-user-name", PRIVATE + b"user")
            reply += attribute(0x21, "job-k-octets", struct.pack(">i", 12))
            reply += attribute(0x21, "job-impressions-completed", struct.pack(">i", index))
            reply += attribute(0x23, "job-state", struct.pack(">i", state))
            reply += attribute(0x21, "time-at-creation", struct.pack(">i", 1700000000))
            reply += attribute(0x21, "time-at-processing", struct.pack(">i", 1700000000))
            reply += attribute(0x41, "job-printer-state-message", PRIVATE + b"state-message")
        reply += b"\x03"
        self.send_response(200)
        self.send_header("Content-Type", "application/ipp")
        self.send_header("Content-Length", str(len(reply)))
        self.end_headers()
        self.wfile.write(reply)


def render(states, *, ipp_status=0):
    with tempfile.TemporaryDirectory() as directory, ThreadingHTTPServer(("127.0.0.1", 0), JobsBackend) as server:
        server.states = states
        server.ipp_status = ipp_status
        server.requests = []
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01})
        thread.start()
        try:
            port = str(server.server_port)
            env = dict(
                PATH="/usr/bin:/bin", HOME=directory, CUPS_SERVER="127.0.0.1:" + port,
                IPP_PORT=port, SERVER_NAME="localhost", SERVER_PORT=port, LANG="en_US.UTF-8",
                REQUEST_METHOD="GET", REQUEST_URI="/jobs/", SCRIPT_NAME="/jobs/", QUERY_STRING="",
                PATH_INFO="/", CUPS_DATADIR=str(DATADIR), REMOTE_ADDR="127.0.0.1",
                SERVER_PROTOCOL="HTTP/1.1",
            )
            result = subprocess.run([str(CGI)], env=env, capture_output=True, timeout=7, check=True)
        finally:
            server.shutdown()
            thread.join()
        if server.requests != [("/", b"\x00\x0a")]:
            raise AssertionError(f"expected one loopback IPP Get-Jobs, received {server.requests!r}")
    headers, _, body = result.stdout.replace(b"\r\n", b"\n").partition(b"\n\n")
    if b"content-type: text/html" not in headers.lower() or not body:
        raise AssertionError("jobs.cgi did not render an HTML page")
    return body


if __name__ == "__main__":
    import sys

    sys.stdout.buffer.write(render([int(state) for state in sys.argv[1:]]))
