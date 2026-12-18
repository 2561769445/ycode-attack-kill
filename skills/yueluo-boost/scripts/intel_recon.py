#!/usr/bin/env python3
"""intel_recon.py — 多平台最新漏洞情报一键检索（ARTEX yueluo-boost）
用法: python3 intel_recon.py <关键词> [--cve CVE-XXXX-YYYY]
输出: 各平台命中摘要，写入当前目录 intel_<关键词>.md"""
import json, sys, urllib.request, urllib.parse, os, time
sys.stdout.reconfigure(encoding='utf-8')

UA = {'User-Agent': 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36'}
kw = sys.argv[1] if len(sys.argv) > 1 else ''
cve = ''
if '--cve' in sys.argv:
    cve = sys.argv[sys.argv.index('--cve') + 1]
out = [f'# 情报检索: {kw or cve}  @ {time.strftime("%Y-%m-%d %H:%M")}']

def get(url, timeout=15):
    r = urllib.request.Request(url, headers=UA)
    try:
        with urllib.request.urlopen(r, timeout=timeout) as resp:
            return resp.read().decode('utf-8', 'replace')
    except Exception as e:
        return f'[ERR] {e}'

# 1) NVD API 2.0
if kw:
    u = 'https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=' + urllib.parse.quote(kw) + '&resultsPerPage=10'
    d = get(u)
    out.append('## NVD')
    try:
        for it in json.loads(d).get('vulnerabilities', [])[:10]:
            v = it['cve']
            des = next((x['value'] for x in v['descriptions'] if x['lang'] == 'en'), '')
            out.append(f"- {v['id']} ({v.get('published','')[:10]}): {des[:160]}")
    except Exception:
        out.append('  ' + d[:200])
# 2) NVD 单 CVE 详情
if cve:
    d = get('https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=' + cve)
    out.append(f'## NVD {cve}')
    try:
        v = json.loads(d)['vulnerabilities'][0]['cve']
        des = next((x['value'] for x in v['descriptions'] if x['lang'] == 'en'), '')
        sev = v.get('metrics', {})
        out.append(f'- {des[:400]}')
        for k in sev:
            for m in sev[k]:
                out.append(f"- [{k}] {m.get('cvssData',{}).get('baseScore')} {m.get('cvssData',{}).get('vectorString','')}")
    except Exception:
        out.append('  ' + d[:300])
# 3) GitHub PoC 仓库（最新优先）
q = cve or kw
d = get('https://api.github.com/search/repositories?q=' + urllib.parse.quote(q) + '&sort=updated&per_page=10')
out.append('## GitHub PoC 仓库（按更新时间）')
try:
    for it in json.loads(d).get('items', [])[:10]:
        out.append(f"- {it['full_name']} ★{it['stargazers_count']} {it['updated_at'][:10]} | {(it.get('description') or '')[:120]} | {it['html_url']}")
except Exception:
    out.append('  ' + d[:200])
# 4) trickest CVE 大仓
if cve:
    y = cve.split('-')[1]
    d = get(f'https://raw.githubusercontent.com/trickest/cve/main/{y}/{cve}.json')
    out.append(f'## trickest {cve}')
    if d.startswith('[ERR]'):
        out.append('  无记录')
    else:
        try:
            for r in json.loads(d)[:5]:
                out.append(f"- {r.get('url','')[:120]}")
        except Exception:
            out.append('  ' + d[:300])
# 5) Vulners
d = get('https://vulners.com/api/v3/search/id/?query=' + urllib.parse.quote(q))
out.append('## Vulners')
try:
    res = json.loads(d).get('data', {}).get('search', [])[:8]
    for r in res:
        out.append(f"- {r.get('_id')} ({r.get('cvss',{}).get('score','')}) {(r.get('description') or '')[:120]}")
except Exception:
    out.append('  ' + d[:200])

md = '\n'.join(out)
fn = f'intel_{(cve or kw).replace(" ","_")[:40]}.md'
io.open(fn, 'w', encoding='utf-8').write(md)
print(md[:4000])
print(f'\n[saved] {fn}')
