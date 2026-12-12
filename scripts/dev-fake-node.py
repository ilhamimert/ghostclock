#!/usr/bin/env python3
"""Sahte node: korelasyona mTLS üzerinden sağlık olayı gönderir (yalnız test).

`signals` anahtarı BİLİNÇLİ olarak gönderilmez (eski ajan uyumluluğu).
Kullanım:
  dev-fake-node.py --port N --tls DİZİN --node l2-node Degraded:5 Healthy:5
Her "DURUM:SANİYE" aşaması 2 Hz ile gönderilir.
"""
import argparse
import json
import os
import socket
import ssl
import time


def event(node, state):
    bad = state != "Healthy"
    return {
        "type": "health",
        "node_id": node,
        "iface": "eth0",
        "leg": "a",
        "ts_unix_ms": int(time.time() * 1000),
        "state": state,
        "health": 40.0 if bad else 100.0,
        "confidence": 0.9,
        "offset_ns": 1500 if bad else 20,
        "gm_identity": 1,
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, required=True)
    ap.add_argument("--tls", required=True)
    ap.add_argument("--node", required=True)
    ap.add_argument("phases", nargs="+")
    args = ap.parse_args()

    context = ssl.create_default_context(cafile=os.path.join(args.tls, "ca.pem"))
    context.load_cert_chain(
        os.path.join(args.tls, args.node + ".pem"),
        os.path.join(args.tls, args.node + ".key"),
    )
    with socket.create_connection(("127.0.0.1", args.port), timeout=10) as raw:
        with context.wrap_socket(raw, server_hostname="correlator") as tls:
            for phase in args.phases:
                state, seconds = phase.split(":")
                for _ in range(int(seconds) * 2):
                    line = json.dumps(event(args.node, state)) + "\n"
                    tls.sendall(line.encode("utf-8"))
                    time.sleep(0.5)


if __name__ == "__main__":
    main()
