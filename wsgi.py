import io
import os
import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from app import AwleloHandler


class _DummySocket:
    def __init__(self, rfile: io.BytesIO, wfile: io.BytesIO):
        self._rfile = rfile
        self._wfile = wfile

    def makefile(self, mode="rb", *args, **kwargs):
        return self._rfile if "r" in mode else self._wfile

    def sendall(self, data: bytes):
        self._wfile.write(data)

    def close(self):
        pass


def application(environ, start_response):
    method = environ.get("REQUEST_METHOD", "GET")
    path = environ.get("PATH_INFO", "/")
    query = environ.get("QUERY_STRING", "")
    full_path = f"{path}?{query}" if query else path

    body_len = int(environ.get("CONTENT_LENGTH") or 0)
    body = environ["wsgi.input"].read(body_len) if body_len > 0 else b""

    raw_req = f"{method} {full_path} HTTP/1.1\r\n".encode("latin1")
    for k, v in environ.items():
        if k.startswith("HTTP_"):
            header_name = k[5:].replace("_", "-").title()
            raw_req += f"{header_name}: {v}\r\n".encode("latin1")
    if body_len > 0:
        raw_req += f"Content-Length: {body_len}\r\n".encode("latin1")
    if environ.get("CONTENT_TYPE"):
        raw_req += f"Content-Type: {environ['CONTENT_TYPE']}\r\n".encode("latin1")
    raw_req += b"\r\n" + body

    rfile = io.BytesIO(raw_req)
    wfile = io.BytesIO()
    sock = _DummySocket(rfile, wfile)

    AwleloHandler(sock, (environ.get("REMOTE_ADDR", "127.0.0.1"), 0), None)

    raw_resp = wfile.getvalue()
    head, _, resp_body = raw_resp.partition(b"\r\n\r\n")
    lines = head.decode("latin1").split("\r\n")
    status_line = lines[0].split(" ", 1)[1] if " " in lines[0] else "200 OK"
    headers = []
    for line in lines[1:]:
        if ":" in line:
            hk, hv = line.split(":", 1)
            if hk.strip().lower() not in ("transfer-encoding", "connection"):
                headers.append((hk.strip(), hv.strip()))

    start_response(status_line, headers)
    return [resp_body]