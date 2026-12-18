#!/usr/bin/env python3
"""mobile_api_test.py — 移动端 API 隐藏端点发现（yueluo-boost）
用法: python3 mobile_api_test.py <目标域名> [--port 443] [--ssl]
自动测试: 不同 UA / 移动端路径 / 移动端API版本 / App-only端点"""
import urllib.request, urllib.error, ssl, sys, json
sys.stdout.reconfigure(encoding='utf-8')
import argparse
p = argparse.ArgumentParser()
p.add_argument('domain')
p.add_argument('--port', type=int, default=443)
p.add_argument('--ssl', action='store_true', default=True)
p.add_argument('--paths', help='自定义路径文件')
args = p.parse_args()

proto = 'https' if args.ssl else 'http'
BASE = f'{proto}://{args.domain}:{args.port}'
ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE

UAS = {
    'android': 'Dalvik/2.1.0 (Linux; U; Android 13; SM-G991B)',
    'ios': 'MyApp/2.1 CFNetwork/1410 Darwin/22.4.0',
    'iphone': 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15',
    'okhttp': 'okhttp/4.10.0',
    'weixin_mp': 'MicroMessenger/8.0.40',
}
PATHS = [
    '/m/', '/m/api/', '/mobile/', '/app/', '/app/api/', '/mobile/api/', '/api/app/',
    '/api/mobile/', '/api/v1/mobile/', '/api/v2/mobile/', '/wap/', '/wap/api/',
    '/h5/', '/h5/api/', '/mini/', '/miniapp/', '/mp/', '/app/v1/', '/app/v2/',
    '/app/api/v1/', '/mobile/v1/', '/m/api/v1/', '/app/index.php', '/m/index.php',
    '/gateway/mobile/', '/gateway/app/', '/gateway/h5/',
]
FOUND = []

def test(path, ua):
    url = BASE + path
    req = urllib.request.Request(url)
    req.add_header('User-Agent', UAS.get(ua, ua))
    try:
        with urllib.request.urlopen(req, timeout=8, context=ctx) as r:
            body = r.read(200).decode('utf-8', 'replace')
            return r.status, len(body), body[:100]
    except urllib.error.HTTPError as e:
        return e.code, 0, ''
    except Exception:
        return 0, 0, ''

def test_ua_swap(path):
    results = {}
    for ua_name, ua_str in UAS.items():
        st, sz, body = test_path_with_ua(path, ua_str)
        results[ua_name] = (st, sz)
    return results

def test_path_with_ua(path, ua):
    url = BASE + path
    req = urllib.request.Request(url)
    req.add_header('User-Agent', ua)
    try:
        with urllib.request.urlopen(req, timeout=8, context=ctx) as r:
            return r.status, len(r.read(200))
    except Exception:
        return 0, 0

print(f'[*] 目标: {BASE}')
print(f'[*] UA 切换差异测试...')
base_st = None
for ua_name, ua_str in UAS.items():
    st = test_path_with_ua('/', ua_str)[0]
    if base_st is None:
        base_st = st
    if st != base_st:
        print(f'  [!] UA={ua_name}: {st} (与基线 {base_st} 不同!)')

print('\n[*] 移动端路径扫描...')
for path in PATHS:
    for ua_name in ('android', 'iphone', 'weixin_mp'):
        st, sz, body = test(path, ua_name)
        if st and st not in (404, 403):
            FOUND.append((path, ua_name, st, sz, body[:60]))
            print(f'  [+] {path} [{ua_name}] {st} {sz}B | {body[:60]}')

print(f'\n[汇总] 发现 {len(FOUND)} 个移动端可达端点')
for f in FOUND:
    print(f'  {f[0]} [{f[1]}] {f[2]}')
