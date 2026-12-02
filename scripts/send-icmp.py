#!/usr/bin/env python3
# Отправляет ICMP echo-request с подставленным адресом источника.
import socket
import struct
import sys

src, dst = sys.argv[1], sys.argv[2]


def cksum(buf):
    if len(buf) % 2:
        buf += b'\0'
    total = sum(struct.unpack('!%dH' % (len(buf) // 2), buf))
    total = (total >> 16) + (total & 0xffff)
    total += total >> 16
    return ~total & 0xffff


payload = b'icmp-whitelist-test'
icmp = struct.pack('!BBHHH', 8, 0, 0, 0x1234, 1) + payload
icmp = struct.pack('!BBHHH', 8, 0, cksum(icmp), 0x1234, 1) + payload
ip = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(icmp), 0, 0, 64, 1, 0,
                 socket.inet_aton(src), socket.inet_aton(dst))

sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
sock.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
for _ in range(3):
    sock.sendto(ip + icmp, (dst, 0))
print('sent 3 packets src=%s dst=%s' % (src, dst))
