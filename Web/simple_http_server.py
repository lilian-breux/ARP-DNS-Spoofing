import argparse
import http.server
import socketserver
import os
import time
import json
import socket
import logging
from logging.handlers import RotatingFileHandler
import datetime as date
from urllib.parse import urlsplit

# ------------------------------------------------------------------------------
# This script originates from an older script I wrote for another cybersecurity 
# project.
# ------------------------------------------------------------------------------

# --- Logging setup ------------------------------------------------------------

def build_loggers(log_dir="."):
    """Create rotating loggers for combined text log and JSONL structured log."""
    os.makedirs(log_dir, exist_ok=True)

    combined_logger = logging.getLogger("combined")
    combined_logger.setLevel(logging.INFO)
    if not combined_logger.handlers:
        h = RotatingFileHandler(os.path.join(log_dir, "access_combined.log"), maxBytes=10_000_000, backupCount=5, encoding="utf-8")
        fmt = logging.Formatter("%(message)s")
        h.setFormatter(fmt)
        combined_logger.addHandler(h)

    json_logger = logging.getLogger("jsonl")
    json_logger.setLevel(logging.INFO)
    if not json_logger.handlers:
        h = RotatingFileHandler(os.path.join(log_dir, "access.jsonl"), maxBytes=10_000_000, backupCount=5, encoding="utf-8")
        fmt = logging.Formatter("%(message)s")
        h.setFormatter(fmt)
        json_logger.addHandler(h)

    return combined_logger, json_logger

# --- Utility functions --------------------------------------------------------

def client_ip_from_headers(handler):
    """Return the real client IP, respecting X-Forwarded-For if behind a proxy."""
    xff = handler.headers.get("X-Forwarded-For")
    if xff:
        return xff.split(",")[0].strip()
    return handler.client_address[0]

def try_reverse_dns(ip, timeout=0.2):
    """Attempt reverse DNS lookup, with a small timeout."""
    try:
        def _lookup():
            return socket.gethostbyaddr(ip)[0]
        old_to = socket.getdefaulttimeout()
        socket.setdefaulttimeout(timeout)
        try:
            return _lookup()
        finally:
            socket.setdefaulttimeout(old_to)
    except Exception:
        return None

# --- Request handler ----------------------------------------------------------

class SingleFileHandler(http.server.SimpleHTTPRequestHandler):
    """HTTP handler that always serves a single file and logs each request."""
    server_version = "MiniHTTP/1.0"

    def __init__(self, *args, file_to_serve="index.html", log_dir=".", **kwargs):
        self.file_to_serve = file_to_serve
        self.combined_logger, self.json_logger = build_loggers(log_dir)
        super().__init__(*args, directory=os.getcwd(), **kwargs)

    # Disable default stderr logging
    def log_message(self, format, *args):
        pass

    def _write_combined(self, ip, host, user, dt, request_line, status, size, referer, ua):
        """Write one line to Apache/Nginx-style combined log."""
        timestamp = dt.strftime("%d/%b/%Y:%H:%M:%S +0000")
        safe = lambda s: s.replace('"', '\\"') if s else "-"
        line = f'{ip} - {user or "-"} [{timestamp}] "{request_line}" {status} {size} "{safe(referer)}" "{safe(ua)}"'
        self.combined_logger.info(line)

    def _write_jsonl(self, payload: dict):
        """Write one JSON-formatted log line."""
        self.json_logger.info(json.dumps(payload, ensure_ascii=False))

    def do_GET(self):
        """Handle GET requests: always serve the same file and log request details."""
        start = time.time()
        ip = client_ip_from_headers(self)
        port = self.client_address[1]
        host = try_reverse_dns(ip)
        ua = self.headers.get("User-Agent", "")
        referer = self.headers.get("Referer", "")
        method = "GET"
        path = self.path
        proto = self.protocol_version
        status = 200
        size = 0

        try:
            # Always serve the target file
            with open(self.file_to_serve, "rb") as f:
                content = f.read()
            size = len(content)
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(size))
            self.end_headers()
            self.wfile.write(content)
        except FileNotFoundError:
            status = 404
            msg = b"File not found"
            size = len(msg)
            self.send_response(status)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(size))
            self.end_headers()
            self.wfile.write(msg)
        except Exception as e:
            status = 500
            body = f"Internal Server Error: {e}".encode("utf-8", "ignore")
            size = len(body)
            self.send_response(status)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(size))
            self.end_headers()
            self.wfile.write(body)
        finally:
            duration_ms = int((time.time() - start) * 1000)

            # Extract the clean path for log readability
            try:
                parsed = urlsplit(path)
                req_path = parsed.path or "/"
                query = f"?{parsed.query}" if parsed.query else ""
                displayed_path = req_path + query
            except Exception:
                displayed_path = path

            request_line = f"{method} {displayed_path} {proto}"
            dt = date.datetime.now(date.timezone.utc)

            # --- Log in both formats ---
            self._write_combined(
                ip=ip, host=host, user="-", dt=dt,
                request_line=request_line, status=status, size=size,
                referer=referer, ua=ua
            )

            record = {
                "ts_utc": dt.isoformat(timespec="seconds") + "Z",
                "ip": ip,
                "port": port,
                "rdns": host,
                "method": method,
                "path": displayed_path,
                "protocol": proto,
                "status": status,
                "bytes": size,
                "duration_ms": duration_ms,
                "user_agent": ua,
                "referer": referer or None,
                "xff": self.headers.get("X-Forwarded-For"),
                "accept_language": self.headers.get("Accept-Language"),
            }
            self._write_jsonl(record)


# --- Main ---------------------------------------------------------------------
if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=80)
    parser.add_argument("--file", required=True, help="File to serve (e.g., index.html)")
    parser.add_argument("--log-dir", default=".", help="Directory for log files")
    args = parser.parse_args()

    handler_factory = lambda *hargs, **hkwargs: SingleFileHandler(
        *hargs, file_to_serve=args.file, log_dir=args.log_dir, **hkwargs
    )

    # Use threading so multiple clients can be handled at once
    class ThreadingTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
        daemon_threads = True
        allow_reuse_address = True

    with ThreadingTCPServer(("", args.port), handler_factory) as httpd:
        print(f"Serving {args.file} on port {args.port}")
        httpd.serve_forever()