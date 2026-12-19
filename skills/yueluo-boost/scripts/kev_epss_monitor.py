#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""KEV/EPSS/NVD 时间轴追新监控器——"按时间追新"那条腿。

与按版本匹配搜已知 CVE（intel_recon）互补：本脚本回答
"过去 N 天，我这套技术栈有什么【新披露】的洞？哪些已在野利用（KEV）？哪些 EPSS 高？"

数据源（全部公开、零依赖 urllib 直连）：
  1. CISA KEV 在野利用目录（dateAdded 时间轴 + 是否进目录）
  2. FIRST EPSS API（利用概率评分，>0.9 = 在野烈度极高）
  3. NVD 2.0 keywordSearch + pubStartDate 窗口（近 N 天新披露）

用法：
  python3 kev_epss_monitor.py --keywords "IIS,ASP.NET,Windows Server 2012" --days 30
  python3 kev_epss_monitor.py -k "Serv-U" -k " exchange" --days 14 --epss 0.5

输出：markdown 台账（新披露/KEV/EPSS 三档），可直接贴进任务知识库/收口检查项。
"""
import argparse
import json
import sys
import time
import urllib.request

UA = {"User-Agent": "Moonfall-recon/1.0 (authorized pentest CVE monitoring)"}
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"
EPSS_TOP_URL = "https://api.first.org/data/v1/epss?results_per_page=100&order=!epss"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


def fetch(url, timeout=45):
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read().decode("utf-8", "replace")


def match(text, keywords):
    t = (text or "").lower()
    return any(k.lower() in t for k in keywords)


def kev_sweep(keywords, days):
    """KEV 目录里：全部匹配关键词的条目；其中 dateAdded 在窗口内的标[新入目录]。"""
    import datetime
    data = json.loads(fetch(KEV_URL))
    cutoff = time.time() - days * 86400
    out = []
    for v in data.get("vulnerabilities", []):
        blob = " ".join(str(v.get(k, "")) for k in
                        ("cveID", "vendorProject", "product", "vulnerabilityName", "shortDescription", "notes"))
        if not match(blob, keywords):
            continue
        added = v.get("dateAdded", "")
        fresh = False
        try:
            fresh = time.mktime(time.strptime(added, "%Y-%m-%dT%H:%M:%S.%fZ" if "." in added else "%Y-%m-%dT%H:%M:%SZ")) >= cutoff
        except Exception:
            pass
        out.append({
            "cve": v.get("cveID"), "fresh": fresh, "dateAdded": added,
            "vendor": v.get("vendorProject"), "product": v.get("product"),
            "name": v.get("vulnerabilityName"), "due": v.get("dueDate"),
            "known_ransomware": v.get("knownRansomwareCampaignUse", "Unknown"),
        })
    return out


def epss_sweep(keywords, top=300):
    """EPSS 高分表前 N 条里，匹配关键词的（EPSS>0.9 基本等于在野烈度顶格）。"""
    out = []
    for off in range(0, top, 100):
        try:
            data = json.loads(fetch(EPSS_TOP_URL + f"&offset={off}"))
        except Exception as e:
            print(f"[!] EPSS 分页 {off} 拉取失败: {e}", file=sys.stderr)
            break
        for it in data.get("data", []):
            if match(it.get("cve", ""), keywords):
                out.append({"cve": it["cve"], "epss": float(it["epss"]), "date": it.get("date")})
    return sorted(out, key=lambda x: -x["epss"])


def epss_by_ids(ids):
    """按 CVE 编号反查 EPSS 评分（批量，每批 100 个）。"""
    out = {}
    for i in range(0, len(ids), 100):
        chunk = ids[i:i + 100]
        try:
            data = json.loads(fetch(EPSS_URL + "?id=" + ",".join(chunk)))
        except Exception as e:
            print(f"[!] EPSS 反查批次 {i} 失败: {e}", file=sys.stderr)
            continue
        for it in data.get("data", []):
            out[it["cve"]] = float(it["epss"])
    return out


def nvd_sweep(keywords, days, per_kw=40):
    """NVD 近 N 天新披露：按关键词逐个查 pubStartDate 窗口。"""
    import datetime
    end = datetime.datetime.utcnow()
    start = end - datetime.timedelta(days=days)
    iso = lambda d: d.strftime("%Y-%m-%dT%H:%M:%S.000")
    out, seen = [], set()
    for kw in keywords:
        url = (f"{NVD_URL}?keywordSearch={urllib.parse.quote(kw)}"
               f"&pubStartDate={iso(start)}&pubEndDate={iso(end)}&resultsPerPage={per_kw}")
        try:
            data = json.loads(fetch(url))
        except Exception as e:
            print(f"[!] NVD 关键词 {kw!r} 拉取失败: {e}", file=sys.stderr)
            continue
        for v in data.get("vulnerabilities", []):
            c = v.get("cve", {})
            cid = c.get("id")
            if not cid or cid in seen:
                continue
            desc = ""
            for d in c.get("descriptions", []):
                if d.get("lang") == "en":
                    desc = d.get("value", "")
                    break
            seen.add(cid)
            out.append({
                "cve": cid, "published": c.get("published", "")[:10],
                "desc": desc[:220], "matched_kw": kw,
                "vuln_status": c.get("vulnStatus", ""),
            })
        time.sleep(1.2)  # NVD 免费档限速礼貌间隔
    return out


def main():
    ap = argparse.ArgumentParser(description="KEV/EPSS/NVD 时间轴追新监控")
    ap.add_argument("--keywords", "-k", action="append", required=True,
                    help="技术栈关键词，可多次（如 -k IIS -k ASP.NET -k \"Windows Server 2012\"）")
    ap.add_argument("--days", type=int, default=30, help="新披露回看窗口（默认 30 天）")
    ap.add_argument("--epss", type=float, default=0.0, help="EPSS 输出阈值（默认 0=全部命中项）")
    ap.add_argument("--top", type=int, default=300, help="EPSS 高分表扫描深度")
    a = ap.parse_args()

    kws = []
    for k in a.keywords:
        kws.extend(x.strip() for x in k.split(",") if x.strip())

    print(f"# 框架漏洞联网搜查 · 关键词 {kws} · 新披露窗口 {a.days} 天 · {time.strftime('%Y-%m-%d %H:%M')}\n")

    kev = kev_sweep(kws, a.days)
    nv = nvd_sweep(kws, a.days)

    print("\n## 一、KEV 在野利用目录命中（进目录=有真实攻击在打）\n")
    if kev:
        fresh = [k for k in kev if k["fresh"]]
        for k in (fresh + [x for x in kev if not x["fresh"]]):
            mark = f"🆕近{a.days}天新入目录" if k["fresh"] else "存量"
            ran = "；勒索软件在用" if "Known" in k["known_ransomware"] else ""
            print(f"- **{k['cve']}** [{mark}{ran}] {k['vendor']} {k['product']} — {k['name']}（列目录:{k['dateAdded'][:10]}，联邦补救期限:{k['due']}）")
    else:
        print("- 无命中")

    print(f"\n## 二、NVD 近 {a.days} 天新披露（EOL≠无新洞——没人发补丁恰是最爱被打的）\n")
    if nv:
        for x in nv:
            print(f"- **{x['cve']}**（{x['published']}，{x['vuln_status']}）[{x['matched_kw']}] {x['desc']}")
    else:
        print("- 窗口内无新披露")

    print("\n## 三、命中项的 EPSS 利用概率（1.0=顶格）\n")
    ids = list(dict.fromkeys([k["cve"] for k in kev] + [x["cve"] for x in nv]))
    if ids:
        scores = epss_by_ids(ids)
        rows = sorted(scores.items(), key=lambda x: -x[1])
        hit = False
        for c, sc in rows[:30]:
            if sc >= a.epss:
                hit = True
                print(f"- **{c}** EPSS={sc:.3f}" + (" ← 在野烈度顶格，立即实测" if sc >= 0.9 else ""))
        if not hit:
            print("- 命中项暂无 EPSS≥阈值 的评分（新披露常见：评分需数日聚合）")
    else:
        print("- 无命中项可反查")

    print("\n---\n处置纪律：KEV命中/EPSS≥0.9 → 立即搜 PoC 对范围内目标实测并回写 finding；")
    print("EOL 平台收口判定必须先过本台账（EOL≠无新洞）。")


if __name__ == "__main__":
    main()
