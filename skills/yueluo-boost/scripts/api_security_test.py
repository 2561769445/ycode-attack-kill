#!/usr/bin/env python3
"""api_security_test.py — GraphQL/gRPC/REST API 安全测试（yueluo-boost）
用法: python3 api_security_test.py <base-url> [--token <auth>] [--type graphql|rest|both]"""
import sys, json, urllib.request, urllib.error
sys.stdout.reconfigure(encoding='utf-8')
import argparse
p = argparse.ArgumentParser()
p.add_argument('url', help='API base URL')
p.add_argument('--token', help='认证 token')
p.add_argument('--type', default='both', choices=['graphql', 'rest', 'both'])
args = p.parse_args()

def gql(query, token=None):
    req = urllib.request.Request(args.url, method='POST')
    req.add_header('Content-Type', 'application/json')
    if token: req.add_header('Authorization', f'Bearer {token}')
    req.data = json.dumps({'query': query}).encode()
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            return r.status, json.loads(r.read().decode('utf-8', 'replace'))
    except urllib.error.HTTPError as e:
        try: return e.code, json.loads(e.read().decode('utf-8', 'replace'))
        except: return e.code, {}
    except Exception as e:
        return 'ERR', {'error': str(e)}

print('=' * 40)
print('GraphQL API 安全测试')
print('=' * 40)
print('\n--- 1. Introspection 查询 ---')
INTROSPECTION = '{ __schema { types { name fields { name type { name kind } } } } }'
st, d = gql(INTROSPECTION, args.token)
if st == 200 and 'data' in d:
    types = d.get('data', {}).get('__schema', {}).get('types', [])
    interesting = [t['name'] for t in types if not t['name'].startswith('__')]
    print(f'[HIGH] Introspection 开启! 暴露 {len(interesting)} 个类型')
    print(f'  关键类型: {interesting[:20]}')
else:
    print(f'  Introspection 关闭或不可用 (status={st})')

print('\n--- 2. 未授权操作测试 ---')
for op in ['{ __typename }', '{ users { id email password } }', 'mutation { deleteUser(id: 1) }']:
    st, d = gql(op, args.token)
    err = d.get('errors', [{}])[0].get('message', '') if 'errors' in d else ''
    if st == 200 and 'data' in d and d.get('data'):
        print(f'  [!] {op[:40]} → 200 有数据! (未授权访问)')
    else:
        print(f'  [OK] {op[:40]} → {st} {err[:50]}')

print('\n--- 3. 深度查询 DoS ---')
DEEP = '{ ' + ' '.join(f't{i}: __typename' for i in range(1000)) + ' }'
st, d = gql(DEEP, args.token)
print(f'  1000字段查询: {st}')

print('\n' + '=' * 40)
print('REST API 安全测试')
print('=' * 40)

def rest(method, path, body=None, token=None):
    import urllib.request, urllib.error
    url = args.url.rstrip('/') + path
    req = urllib.request.Request(url, method=method)
    if token: req.add_header('Authorization', f'Bearer {token}')
    if body:
        req.add_header('Content-Type', 'application/json')
        req.data = json.dumps(body).encode()
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            return r.status, r.read(200).decode('utf-8', 'replace')
    except urllib.error.HTTPError as e:
        return e.code, e.read(200).decode('utf-8', 'replace')
    except Exception as e:
        return 'ERR', str(e)[:80]

REST_PATHS = [
    ('GET', '/api/users', '用户列表'),
    ('GET', '/api/v1/users', '用户列表v1'),
    ('GET', '/api/admin/users', '管理员用户列表'),
    ('GET', '/api/me', '当前用户'),
    ('GET', '/api/config', '系统配置'),
    ('GET', '/api/debug', '调试信息'),
    ('POST', '/api/users', '创建用户'),
    ('DELETE', '/api/users/1', '删除用户'),
    ('PATCH', '/api/users/1', '修改用户'),
    ('GET', '/api/internal/status', '内部状态'),
    ('GET', '/actuator/env', 'Spring环境'),
]
print('\n--- REST 端点扫描 ---')
for method, path, desc in REST_PATHS:
    st, body = rest(method, path, body={'test': 1} if method in ('POST', 'PATCH') else None, token=args.token)
    if st in (200, 201):
        print(f'  [!] {method} {path} → {st} ({desc}) 有数据!')
    elif st in (401, 403):
        print(f'  [OK] {method} {path} → {st} (有保护)')
    elif st == 404:
        pass
    else:
        print(f'  [?] {method} {path} → {st}')
