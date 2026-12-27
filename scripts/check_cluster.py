#!/usr/bin/env python3
"""Kiểm tra cụm Recovery local qua Orchestrator /health và /e2e.

Lưu ý: log JSON minh chứng phải lấy từ checker chính thức trong gói đề
(log có dòng RECOGNIZED=YES). Script này chỉ giúp quan sát nhanh.

Ví dụ:
    python3 check_cluster.py --once
    python3 check_cluster.py --interval 60
"""
import argparse
import json
import sys
import time
import urllib.error
import urllib.request

NODES = ["gateway", "ember", "depot", "vault"]
REQUIRED_MANIFEST = ["order", "ref", "lot", "stage"]


def http_get(url, timeout=5.0):
    try:
        with urllib.request.urlopen(url, timeout=timeout) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")
    except Exception as e:  # noqa: BLE001
        return None, repr(e)


def deep_find(obj, wanted):
    """Tìm mọi value của key (không phân biệt hoa thường) trong JSON lồng nhau."""
    found = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            if str(k).lower() == wanted:
                found.append(v)
            found.extend(deep_find(v, wanted))
    elif isinstance(obj, list):
        for item in obj:
            found.extend(deep_find(item, wanted))
    return found


def as_json(text):
    try:
        return json.loads(text)
    except Exception:  # noqa: BLE001
        return None


def check_once(base):
    base = base.rstrip("/")
    print("=" * 60)
    print("BASE:", base)

    # --- /health ---
    st, body = http_get(base + "/health")
    print(f"[/health] HTTP {st}")
    hj = as_json(body)
    print(json.dumps(hj, indent=2, ensure_ascii=False) if hj is not None else body)

    health_ok = False
    nodes_up = 0
    if isinstance(hj, (dict, list)):
        # tìm trạng thái các node theo nhiều kiểu cấu trúc khác nhau
        for name in NODES:
            vals = deep_find(hj, name)
            cand = [v for v in vals if isinstance(v, (str, dict))]
            status = ""
            for v in cand:
                if isinstance(v, str):
                    status = v
                elif isinstance(v, dict):
                    for key in ("status", "state", "health"):
                        if key in v:
                            status = str(v[key])
                            break
                if status:
                    break
            up = status.strip().lower() in ("up", "ok", "healthy", "running", "ready")
            print(f"  node {name:8s}: {status or '?'} -> {'UP' if up else 'CHƯA UP'}")
            if up:
                nodes_up += 1
        health_ok = nodes_up == len(NODES)
    print(f"[health] {nodes_up}/4 node UP")

    # --- /e2e ---
    st2, body2 = http_get(base + "/e2e")
    print(f"[/e2e] HTTP {st2}")
    ej = as_json(body2)
    print(json.dumps(ej, indent=2, ensure_ascii=False) if ej is not None else body2)

    e2e_ok = False
    if isinstance(ej, (dict, list)):
        overall_vals = deep_find(ej, "overall")
        overall = str(overall_vals[0]).strip().upper() if overall_vals else ""
        manifest_hits = []
        for fld in REQUIRED_MANIFEST:
            vals = deep_find(ej, fld)
            present = any(v not in (None, "", [], {}) for v in vals)
            manifest_hits.append(present)
            print(f"  manifest {fld:5s}: {'có' if present else 'THIẾU'}")
        e2e_ok = (st2 == 200) and (overall == "OK") and all(manifest_hits)
        print(f"[e2e] overall={overall or '?'} st={st2} manifest={sum(manifest_hits)}/4")

    ok = bool(health_ok and e2e_ok)
    print("KẾT QUẢ:", "ĐẠT (theo kiểm tra sơ bộ)" if ok else "CHƯA ĐẠT")
    return ok


def main():
    ap = argparse.ArgumentParser(description="Kiểm tra /health và /e2e của cụm local")
    ap.add_argument("--base", default="http://127.0.0.1:8090")
    ap.add_argument("--once", action="store_true", help="chạy 1 lần rồi thoát")
    ap.add_argument("--interval", type=float, default=60.0, help="chu kỳ (giây) khi lặp")
    args = ap.parse_args()

    if args.once:
        return 0 if check_once(args.base) else 1

    try:
        while True:
            check_once(args.base)
            print(f"ngủ {args.interval:g}s... (Ctrl+C để dừng)")
            time.sleep(args.interval)
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    sys.exit(main())
