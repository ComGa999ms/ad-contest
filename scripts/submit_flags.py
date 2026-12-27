#!/usr/bin/env python3
"""Nộp flag A-D tới FAUST submission (mặc định 10.201.0.1:6666).

Quy tắc: mỗi flag một dòng, chờ phản hồi OK/DUP/OWN/OLD/INV/ERR.
Không spam: mặc định giãn cách 0.2s giữa các flag và tự dedupe.

Ví dụ:
    python3 submit_flags.py --flag 'W1{...}'
    python3 submit_flags.py --file flags.txt
    cat flags.txt | python3 submit_flags.py
    python3 submit_flags.py --file flags.txt --dry-run
"""
import argparse
import socket
import sys
import time


def recv_reply(sock, timeout=5.0):
    sock.settimeout(timeout)
    chunks = []
    while True:
        try:
            data = sock.recv(4096)
        except socket.timeout:
            break
        if not data:
            break
        chunks.append(data)
        if b"\n" in data:
            break
    return b"".join(chunks).decode("utf-8", "replace").strip()


def main():
    ap = argparse.ArgumentParser(description="Nộp flag tới FAUST submission")
    ap.add_argument("--host", default="10.201.0.1")
    ap.add_argument("--port", type=int, default=6666)
    ap.add_argument("--file", help="file chứa flag, 1 flag/dòng (dòng # là comment)")
    ap.add_argument("--flag", action="append", default=[], help="flag truyền trực tiếp, lặp lại được")
    ap.add_argument("--delay", type=float, default=0.2, help="giãn cách giữa các flag (giây)")
    ap.add_argument("--timeout", type=float, default=5.0)
    ap.add_argument("--dry-run", action="store_true", help="chỉ in ra, không kết nối")
    args = ap.parse_args()

    flags = list(args.flag)
    if args.file:
        with open(args.file, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#"):
                    flags.append(line)
    if not flags and not sys.stdin.isatty():
        for line in sys.stdin:
            line = line.strip()
            if line and not line.startswith("#"):
                flags.append(line)

    # dedupe, giữ thứ tự
    seen, uniq = set(), []
    for fl in flags:
        fl = fl.strip()
        if fl and fl not in seen:
            seen.add(fl)
            uniq.append(fl)

    if not uniq:
        print("Không có flag nào. Dùng --flag, --file hoặc stdin.", file=sys.stderr)
        return 1

    if args.dry_run:
        for fl in uniq:
            print("DRY-RUN:", fl)
        return 0

    with socket.create_connection((args.host, args.port), timeout=args.timeout) as sock:
        for fl in uniq:
            try:
                sock.sendall((fl + "\n").encode())
                reply = recv_reply(sock, timeout=args.timeout)
            except (BrokenPipeError, ConnectionResetError) as e:
                print(f"{fl} -> [LỖI KẾT NỐI: {e}]", file=sys.stderr)
                break
            print(f"{fl} -> {reply or '(không phản hồi)'}")
            if args.delay > 0:
                time.sleep(args.delay)
    return 0


if __name__ == "__main__":
    sys.exit(main())
