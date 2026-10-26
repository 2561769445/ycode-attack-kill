#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""双账号流量diff自动IDOR v1.0 — 对比两个session的响应目录, 差异=IDOR候选
用法: python idor_diff.py --a <sessionA目录> --b <sessionB目录> [--out candidates.txt]
配合: 双Chrome铁律(9222+9223)各登账号 → 同端点请求响应分别导出到两个目录 → 跑diff
"""
import os, sys, hashlib, argparse

# Windows GBK控制台兼容
try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

def h(p):
    with open(p, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()[:16]

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--a", required=True)
    ap.add_argument("--b", required=True)
    ap.add_argument("--out", default="")
    args = ap.parse_args()
    fa = {f: os.path.join(args.a, f) for f in os.listdir(args.a) if os.path.isfile(os.path.join(args.a, f))}
    fb = {f: os.path.join(args.b, f) for f in os.listdir(args.b) if os.path.isfile(os.path.join(args.b, f))}
    common = sorted(set(fa) & set(fb))
    only_a = sorted(set(fa) - set(fb))
    only_b = sorted(set(fb) - set(fa))
    print(f"文件: A={len(fa)} B={len(fb)} 共同={len(common)}")
    print("\n[IDOR候选] 同名端点响应不同(按长度差排序, 需人工判定: 越权数据差异 vs 时间戳噪声):")
    rows = []
    for f in common:
        sa, sb = os.path.getsize(fa[f]), os.path.getsize(fb[f])
        if h(fa[f]) != h(fb[f]):
            rows.append((abs(sa - sb), f, sa, sb))
    for d, f, sa, sb in sorted(rows, reverse=True)[:30]:
        print(f"- {f}: A={sa}B B={sb}B Δ={d}")
    if not rows:
        print("  无差异")
    if only_a:
        print(f"\n[仅A有] {only_a[:10]}")
    if only_b:
        print(f"[仅B有] {only_b[:10]}")
    if args.out and rows:
        with open(args.out, "w", encoding="utf-8") as o:
            o.write("\n".join(f"{f}\t{sa}\t{sb}" for d, f, sa, sb in sorted(rows, reverse=True)))
        print(f"\n已写: {args.out}")

if __name__ == "__main__":
    main()
