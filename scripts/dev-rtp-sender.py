#!/usr/bin/env python3
# Sentetik RTP göndericisi (test amaçlı) — GC_IAT_BUCKETS/PDV mantığını
# gerçek paket akışıyla test etmek için. Gerçek codec/payload YOK, yalnız
# doğru RTP başlığı (drain_rtp'nin okuduğu alanlar: seq, ssrc, timestamp).
import socket
import struct
import sys
import time

group = sys.argv[1] if len(sys.argv) > 1 else "239.20.0.10"
port = int(sys.argv[2]) if len(sys.argv) > 2 else 5004
iface_ip = sys.argv[3] if len(sys.argv) > 3 else None  # multicast TTL/if icin
count = int(sys.argv[4]) if len(sys.argv) > 4 else 50
drop_every = int(sys.argv[5]) if len(sys.argv) > 5 else 10  # kasitli kayip simule et

s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 8)

ssrc = 0xDEADBEEF
seq = 0
ts = 1000
sent = 0
for i in range(count):
    seq = (seq + 1) & 0xFFFF
    if drop_every and (i % drop_every == drop_every - 1):
        seq = (seq + 1) & 0xFFFF  # bu paketi hic gondermeden seq'i atla -> kayip simule
        continue
    header = struct.pack("!BBHII", 0x80, 96, seq, ts, ssrc)
    payload = b"\x00" * 32
    s.sendto(header + payload, (group, port))
    sent += 1
    ts += 90
    time.sleep(0.01)

print(f"gonderildi: {sent} paket, ssrc={ssrc:#x}, son seq={seq}")
