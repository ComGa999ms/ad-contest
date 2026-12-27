#!/usr/bin/env python3
"""Client TCP dòng lệnh đơn giản để khám phá service local.

Ví dụ:
    python3 tcp_cli.py 127.0.0.1 61551
    python3 tcp_cli.py 127.0.0.1 7070 --send HELP
    python3 tcp_cli.py 127.0.0.1 7070 --send HELP --send LIST
"""
import argparse
import socket
import sys
import time


def recv_all(sock, timeout=1.0, max_bytes=65536):
    sock.settimeout(timeout)
    out = b""
    while len(out) < max_bytes:
        try:
            chunk = sock.recv(4096)
        except socket.timeout:
            break
        except OSError:
            break
        if not chunk:
            break
        out += chunk
    return out


def show(data):
    if not data:
        return
    text = data.decode("utf-8", "replace")
    sys.stdout.write(text)
    if not text.endswith("\n"):
        sys.stdout.write("\n")
    sys.stdout.flush()


def main():
    ap = argparse.ArgumentParser(description="TCP line client để khám phá service")
    ap.add_argument("host")
    ap.add_argument("port", type=int)
    ap.add_argument("--send", action="append", default=[], help="gửi 1 dòng rồi đọc phản hồi")
    ap.add_argument("--timeout", type=float, default=1.5, help="thời gian chờ đọc (giây)")
    ap.add_argument("--connect-timeout", type=float, default=5.0)
    args = ap.parse_args()

    with socket.create_connection((args.host, args.port), timeout=args.connect_timeout) as s:
        banner = recv_all(s, timeout=0.5)
        if banner:
            show(banner)

        if args.send:
            for line in args.send:
                print(">>>", line)
                s.sendall((line + "\n").encode())
                time.sleep(0.05)
                show(recv_all(s, timeout=args.timeout))
        else:
            for raw in sys.stdin:
                line = raw.rstrip("\n")
                if line in (".quit", ".exit"):
                    break
                s.sendall((line + "\n").encode())
                show(recv_all(s, timeout=args.timeout))
    return 0


if __name__ == "__main__":
    sys.exit(main())
