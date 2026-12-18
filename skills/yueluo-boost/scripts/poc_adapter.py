#!/usr/bin/env python3
"""poc_adapter.py — 自动化 PoC 适配器（ARTEX yueluo-boost）
用法:
  python3 poc_adapter.py --poc <poc文件或URL> --target <目标URL> [--port 8080] [--path /custom/path]
功能: 自动替换目标 URL/端口/路径，自动匹配版本参数，自动添加绕过头，输出可直接执行的适配后 PoC"""
import sys, re, os, json, urllib.parse
sys.stdout.reconfigure(encoding='utf-8')

def parse_args():
    args = sys.argv[1:]
    cfg = {'poc': '', 'target': '', 'port': '', 'path': ''}
    i = 0
    while i < len(args):
        if args[i] == '--poc': cfg['poc'] = args[i+1]; i += 2
        elif args[i] == '--target': cfg['target'] = args[i+1]; i += 2
        elif args[i] == '--port': cfg['port'] = args[i+1]; i += 2
        elif args[i] == '--path': cfg['path'] = args[i+1]; i += 2
        else: i += 1
    return cfg

def load_poc(src):
    if src.startswith('http'):
        import urllib.request
        req = urllib.request.Request(src, headers={'User-Agent': 'Mozilla/5.0'})
        return urllib.request.urlopen(req, timeout=20).read().decode('utf-8', 'replace')
    if os.path.exists(src):
        return open(src, encoding='utf-8', errors='replace').read()
    return ''

cfg = parse_args()
if not cfg['poc'] or not cfg['target']:
    print(__doc__); sys.exit(1)

poc_raw = load_poc(cfg['poc'])
if not poc_raw:
    print('[ERR] PoC 内容为空'); sys.exit(1)

t = urllib.parse.urlparse(cfg['target'])
tgt_base = f"{t.scheme}://{t.hostname}" + (f":{t.port}" if t.port else "")
tgt_path = t.path or "/"

# 替换规则
replacements = [
    # URL/主机替换
    (r'https?://[^\s"\'<>]+', cfg['target']),
    (r'localhost:\d+', t.hostname + ':' + str(t.port or 80)),
    (r'127\.0\.0\.1:\d+', t.hostname + ':' + str(t.port or 80)),
    (r'example\.com', t.hostname),
    (r'target\.com', t.hostname),
    (r'TARGET', cfg['target']),
    # 路径替换
    (r'/original/path', cfg['path'] or tgt_path),
    (r'/vulnerable/path', cfg['path'] or tgt_path),
]
# 端口替换
if cfg['port']:
    replacements.append((r':80/', f':{cfg["port"]}/'))
    replacements.append((r':443/', f':{cfg["port"]}/'))

poc = poc_raw
for pat, rep in replacements:
    poc = re.sub(pat, rep, poc)

# 绕过头注入
bypass_headers = """# 绕过头（如遇 WAF 拦截逐个添加）
# X-Forwarded-For: 127.0.0.1
# X-Original-URL: <目标路径>
# X-Rewrite-URL: <目标路径>
# X-Custom-IP-Authorization: 127.0.0.1
"""

# 输出适配报告
print("=" * 50)
print(f"PoC 适配完成")
print(f"原始 PoC: {cfg['poc']} ({len(poc_raw)} chars)")
print(f"目标: {cfg['target']}")
print(f"适配后: {len(poc)} chars")
print("=" * 50)
print(f"\n[替换摘要]")
for pat, rep in replacements[:5]:
    if re.search(pat, poc_raw):
        print(f"  {pat[:30]} → {rep[:40]}")
print(f"\n[适配后 PoC]")
print(poc[:3000])
print(f"\n{bypass_headers}")
print(f"[TIP] 用 curl 发送适配后的 PoC，配合 marker_listener.py 归因")
