#!/usr/bin/env python3
"""Yerel test alıcısı: gelen POST'ları dizine yazar.

Her yola gelen İLK isteğe 503, sonrakilere 204 döner (yeniden deneme sınanır).
Yalnız 127.0.0.1'de dinler. Kullanım:
  dev-http-capture.py --port N --out DİZİN [--cert PEM --key PEM]
"""
import argparse
import json
import os
import ssl
from http.server import BaseHTTPRequestHandler, HTTPServer


def make_handler(out_dir):
    seen_paths = set()
    counter = [0]

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length)
            status = 204 if self.path in seen_paths else 503
            seen_paths.add(self.path)
            counter[0] += 1
            record = {
                "path": self.path,
                "status": status,
                "headers": {k.lower(): v for k, v in self.headers.items()},
                "body": body.decode("utf-8"),
            }
            name = os.path.join(out_dir, f"req-{counter[0]:04d}.json")
            with open(name + ".tmp", "w", encoding="utf-8") as f:
                json.dump(record, f)
            os.replace(name + ".tmp", name)
            self.send_response(status)
            self.send_header("Content-Length", "0")
            self.send_header("Connection", "close")
            self.end_headers()
            self.close_connection = True

        def log_message(self, fmt, *args):
            print(fmt % args, flush=True)

    return Handler


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--cert")
    ap.add_argument("--key")
    args = ap.parse_args()
    os.makedirs(args.out, exist_ok=True)
    server = HTTPServer(("127.0.0.1", args.port), make_handler(args.out))
    if args.cert:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(args.cert, args.key)
        server.socket = context.wrap_socket(server.socket, server_side=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
