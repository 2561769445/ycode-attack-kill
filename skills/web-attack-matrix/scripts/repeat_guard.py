#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""渗透防重守卫 v4.0 — deepseek-harness repeat-tool-guard 移植
用法:
  python repeat_guard.py log <目标名> --method POST --url https://x/api --body '...' [--exempt]
  python repeat_guard.py query <目标名>

规则: 同一 (方法+canonicalURL+body哈希) 连续≥3次非豁免调用 → 强制提醒换路径。
豁免(不打断计数链): 回连等待/OOB轮询/WAF冷却探测/进度轮询 → --exempt。
纯advisory不block; 被WAF拦的重复调用同样计数。日志落 targets/<名>/repeat_log.jsonl。
"""
import json, os, sys, hashlib, datetime, urllib.parse

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

TARGETS_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "targets")

# 随机/一次性参数不参与重复判定 (timestamp/nonce/sign/callback等)
NOISE_PARAMS = {"_", "_t", "t", "ts", "timestamp", "time", "nonce", "random", "rand",
                "callback", "cb", "jsonp", "sign", "signature", "sig", "token", "v", "ver"}

def canonical_url(url):
    """URL规范化: 去query噪声参数+参数排序, 用于重复判定"""
    p = urllib.parse.urlsplit(url)
    qs = {k: v for k, v in urllib.parse.parse_qsl(p.query, keep_blank_values=True)
          if k.lower() not in NOISE_PARAMS}
    path = urllib.parse.unquote(p.path).rstrip("/") or "/"
    if qs:
        path += "?" + urllib.parse.urlencode(sorted(qs.items()))
    return f"{p.netloc}{path}"

def sig(method, url, body):
    return f"{method.upper()} {canonical_url(url)} #{hashlib.md5((body or '').encode('utf-8', 'replace')).hexdigest()[:10]}"

def log_path(target):
    return os.path.join(TARGETS_DIR, target, "repeat_log.jsonl")

def load(target):
    p = log_path(target)
    if not os.path.exists(p):
        return []
    out = []
    with open(p, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                out.append(json.loads(line))
    return out

def save(target, entries):
    with open(log_path(target), "w", encoding="utf-8") as f:
        for e in entries:
            f.write(json.dumps(e, ensure_ascii=False) + "\n")

def cmd_log(args):
    target, method, url = args.target, args.method, args.url
    body = args.body or ""
    exempt = bool(args.exempt)
    entry = {"ts": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
             "sig": sig(method, url, body), "method": method.upper(),
             "url": canonical_url(url), "exempt": exempt}
    entries = load(target)
    entries.append(entry)
    save(target, entries)
    if exempt:
        print(f"[豁免] {entry['sig']} (不打断计数链)")
        return
    # 连续相同非豁免调用计数 (豁免条目跳过但不断链)
    chain = 1
    for e in reversed(entries[:-1]):
        if e["exempt"]:
            continue
        if e["sig"] == entry["sig"]:
            chain += 1
        else:
            break
    total = sum(1 for e in entries if e["sig"] == entry["sig"] and not e["exempt"])
    print(f"[记录] {entry['sig']} 连续第{chain}次 / 累计{total}次")
    if chain >= 3:
        print(f"⚠️⚠️⚠️ 防重守卫触发: 同一请求连续{chain}次!")
        print(f"    {entry['method']} {entry['url']}")
        print(f"    上一payload结果已分析, 重复发送只会触发WAF封禁/打草惊蛇。换路径或终止。")
        print(f"    豁免情形(回连等待/冷却探测)请加 --exempt 记录。")

def cmd_query(args):
    entries = load(args.target)
    if not entries:
        print(f"{args.target}: 无记录")
        return
    from collections import Counter
    c = Counter(e["sig"] for e in entries if not e["exempt"])
    print(f"{args.target} 共{len(entries)}条 (非豁免{sum(c.values())}条 / 豁免{len(entries)-sum(c.values())}条)")
    for s, n in c.most_common():
        mark = " ⚠️重复" if n >= 3 else ""
        print(f"  x{n} {s}{mark}")
    print("--- 最近5条 ---")
    for e in entries[-5:]:
        print(f"  {e['ts']} {'[豁免]' if e['exempt'] else ''} {e['method']} {e['url']}")

def main():
    if len(sys.argv) < 3:
        print(__doc__)
        sys.exit(1)
    import argparse
    ap = argparse.ArgumentParser(description="渗透防重守卫 v4.0")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p1 = sub.add_parser("log"); p1.add_argument("target")
    p1.add_argument("--method", default="GET"); p1.add_argument("--url", required=True)
    p1.add_argument("--body", default=""); p1.add_argument("--exempt", action="store_true")
    p2 = sub.add_parser("query"); p2.add_argument("target")
    a = ap.parse_args(sys.argv[1:])
    if a.cmd == "log":
        cmd_log(a)
    else:
        cmd_query(a)

if __name__ == "__main__":
    main()
