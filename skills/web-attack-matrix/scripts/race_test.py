#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""并发竞态验证 v1.0 — 支付/优惠券/订票/兑换超卖检测(vul50-46吸收)
用法: python race_test.py <url> [--method POST] [--data 'a=1&b=2'] [--json '{"a":1}'] [-n 30] [--header 'Cookie: x=1']
输出: 状态码分布 + 响应体分布
"""
import requests, sys, argparse, json
from concurrent.futures import ThreadPoolExecutor
from collections import Counter

sys.stdout.reconfigure(encoding='utf-8', errors='replace')

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('url')
    ap.add_argument('--method', default='POST')
    ap.add_argument('--data', default='')
    ap.add_argument('--json', default='')
    ap.add_argument('-n', type=int, default=30)
    ap.add_argument('--header', default='')
    a = ap.parse_args()
    hdr = {}
    if a.header:
        k, v = a.header.split(':', 1)
        hdr[k.strip()] = v.strip()

    def one(i):
        try:
            if a.json:
                r = requests.request(a.method, a.url, json=json.loads(a.json), headers=hdr, timeout=15)
            else:
                r = requests.request(a.method, a.url, data=a.data, headers=hdr, timeout=15)
            return r.status_code, r.text[:200]
        except Exception as e:
            return 0, str(e)[:80]

    with ThreadPoolExecutor(max_workers=a.n) as ex:
        res = list(ex.map(one, range(a.n)))
    codes = Counter(r[0] for r in res)
    bodies = Counter(r[1] for r in res)
    print('状态码分布:', dict(codes))
    print('响应体分布(top5):')
    for b, c in bodies.most_common(5):
        print(f'  [{c}次] {b[:150]}')
    print('判定: 全部200且业务全部成功=疑似无竞态防护(超卖/超领/超额)')

if __name__ == '__main__':
    main()
