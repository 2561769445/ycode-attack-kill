#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""零依赖随机 IPv6 出口 SOCKS5 代理（go-proxy-ipv6-pool 的纯 Python 备胎）。

每个连接从 --cidr 段内随机取一个源 IPv6 bind 后再 connect，目标看到的源地址每连接都不同。
前置（同 ipv6_pool_setup.sh 已完成）：
  sysctl -w net.ipv6.ip_nonlocal_bind=1
  ip -6 route add local <cidr> dev <iface>
  ndppd 对该段代答 NDP

用法:
  python3 ipv6_socks5.py --cidr 2109:3f21:d2c0:e11::/64 --port 1080 [--bind 0.0.0.0]
验证:
  curl --socks5-hostname 127.0.0.1:1080 http://6.ipw.cn
"""
import argparse
import ipaddress
import random
import select
import socket
import struct
import threading

BUFSIZE = 65536
IDLE_TIMEOUT = 120


def random_ipv6(net):
    net_int = int(net.network_address)
    size = net.num_addresses
    return str(ipaddress.IPv6Address(net_int + random.randrange(size)))


def relay(sock_a, sock_b):
    socks = [sock_a, sock_b]
    try:
        while True:
            r, _, _ = select.select(socks, [], [], IDLE_TIMEOUT)
            if not r:
                break
            for s in r:
                data = s.recv(BUFSIZE)
                if not data:
                    return
                (sock_b if s is sock_a else sock_a).sendall(data)
    except OSError:
        pass
    finally:
        for s in socks:
            try:
                s.close()
            except OSError:
                pass


def parse_target(data):
    """返回 (host, port, bytes_consumed)。仅支持 CONNECT 的 ATYP v4/domain/v6。"""
    atyp = data[3]
    if atyp == 1:  # IPv4
        host = socket.inet_ntoa(data[4:8])
        port = struct.unpack('>H', data[8:10])[0]
        return host, port, 10
    if atyp == 3:  # domain
        dlen = data[4]
        host = data[5:5 + dlen].decode('utf-8', 'replace')
        port = struct.unpack('>H', data[5 + dlen:7 + dlen])[0]
        return host, port, 7 + dlen
    if atyp == 4:  # IPv6
        host = socket.inet_ntop(socket.AF_INET6, data[4:20])
        port = struct.unpack('>H', data[20:22])[0]
        return host, port, 22
    return None, None, 0


def connect_out(host, port):
    """IPv6 池优先（随机源 bind），v6 不通回退 v4。返回已连接的 socket。"""
    last = None
    for af in (socket.AF_INET6, socket.AF_INET):
        try:
            infos = socket.getaddrinfo(host, port, af, socket.SOCK_STREAM)
            fam, stype, proto, _, addr = infos[0]
            out = socket.socket(fam, stype, proto)
            if fam == socket.AF_INET6:
                out.bind((random_ipv6(IPV6_NET), 0))
            out.settimeout(20)
            out.connect(addr)
            return out
        except OSError as e:
            last = e
            continue
    raise last


def handle(conn):
    try:
        conn.settimeout(30)
        # 握手: 无鉴权
        hdr = conn.recv(2)
        if len(hdr) < 2 or hdr[0] != 5:
            conn.close()
            return
        conn.sendall(b'\x05\x00')
        req = conn.recv(256)
        if len(req) < 7 or req[1] != 1:  # 仅 CONNECT
            conn.sendall(b'\x05\x07\x00\x01' + b'\x00' * 6)
            conn.close()
            return
        host, port, _ = parse_target(req)
        if not host:
            conn.sendall(b'\x05\x08\x00\x01' + b'\x00' * 6)
            conn.close()
            return
        try:
            out = connect_out(host, port)
        except OSError:
            try:
                conn.sendall(b'\x05\x01\x00\x01' + b'\x00' * 6)  # general failure
            except OSError:
                pass
            conn.close()
            return
        conn.settimeout(None)
        conn.sendall(b'\x05\x00\x00\x01' + b'\x00' * 6)
        relay(conn, out)
    except OSError:
        try:
            conn.close()
        except OSError:
            pass


def main():
    global IPV6_NET
    ap = argparse.ArgumentParser()
    ap.add_argument('--cidr', required=True, help='IPv6 池前缀，如 2001:db8:1::/64')
    ap.add_argument('--port', type=int, default=1080)
    ap.add_argument('--bind', default='0.0.0.0')
    args = ap.parse_args()
    IPV6_NET = ipaddress.ip_network(args.cidr, strict=False)
    if IPV6_NET.version != 6:
        raise SystemExit('cidr 必须是 IPv6 段')
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((args.bind, args.port))
    srv.listen(256)
    print('[*] ipv6 socks5 pool on %s:%d, cidr=%s' % (args.bind, args.port, IPV6_NET), flush=True)
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=handle, args=(conn,), daemon=True).start()


if __name__ == '__main__':
    main()
