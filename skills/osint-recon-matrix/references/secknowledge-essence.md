---
name: secknowledge-essence
description: secknowledge-skill v1.0 - 88636 WooYun + GAARM 150 + OWASP + L1-L4
metadata:
  type: reference
  updated: 2026-06-14
---

# secknowledge-skill v1.0

> WooYun 88636 vulns x 5600+ docs x GAARM 150 x OWASP

## Vuln Frequency (WooYun)
SQLi 27732 / UnAuth 14377 / Logic 8292 / XSS 7532 / InfoLeak 7337 / RCE 6826 / Traversal 2854 / Upload 2711

## SQLi WAF Bypass 9 Types
Inline comment / hex encoding / whitespace replace / logic equivalent / wide-byte / param pollution / chunked / Cookie / XFF

## XSS 4 Contexts
HTML tag / attribute / JS string / URL - 6 bypass: HTML entity / Base64 / CSS / case / double-write / short domain

## Upload Bypass Matrix
case(.Php) / double(.pphphp) / special(.php5/.phtml/.phar) / space-dot / nullbyte / semicolon(IIS) / image-horse / parsing(IIS/Apache/Nginx/Tomcat)

## RCE Bypass
space($IFS) / keyword-split / Base64+Hex / DNSLog OOB / reverse-shell 6lang / disable_functions 6ways

## SSRF 4 Protocols
file:///dict:///gopher:///http://metadata 169.254 - IP bypass: hex/decimal/octal/DNS rebinding/302

## Deserialization
Java: ACED0005 / Fastjson @type JdbcRowSetImpl / PHP: Phar(no unserialize needed) / Python: pickle+yaml

## XXE 5 Payloads + 6 Bypass
FileRead/SSRF/OOB/Error-based/XInclude - UTF-16/param-entity/SVG/DOCX/CDATA

## InfoLeak 6 Chains
Source->Config->DB / VCS->Audit->Injection / Log->Session->Hijack / API->Password->Control

## Logic & Auth
IDOR(horizontal/vertical) / Payment 4phase / PasswordReset 4mode / AuthBypass(IP-spoof/Path/JWT alg:none/Redis)

## Modern Protocols
CORS(ACAO:*+ACAC:true=Critical) / GraphQL introspection DoS / HTTP smuggling CL.TE/TE.CL / OAuth redirect_uri

## High-risk CVE
Log4j2 CVE-2021-44228 / Spring4Shell CVE-2022-22965 / FastJSON CVE-2022-25845 / Struts2 CVE-2017-5638

## L1-L4 Methodology
Surface identification -> Hypothesis -> Boundary exploration -> Defense reverse

## Priority Decision Tree
User input -> SQLi/XSS/RCE(P0) / Admin panel -> UnAuth(P0) / File ops -> Upload/Traversal(P1) / Business -> Logic/IDOR(P1)

Related: [[red-team-persona]] [[tide-wiki-redteam]] [[bank-pentest-reports-essence]]
