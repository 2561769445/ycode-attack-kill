#!/usr/bin/env python3
"""captcha_vote.py — 验证码 OCR 多管线投票识别（yueluo-boost）
用法: python3 captcha_vote.py <图片文件或URL> [候选数k]
依赖: pip install ddddocr requests（缺一自动降级说明）
输出: 最高置信候选 + 按位候选集（错码不消耗验证码时逐个试）"""
import sys, os, io
sys.stdout.reconfigure(encoding='utf-8')

src = sys.argv[1] if len(sys.argv) > 1 else ''
k = int(sys.argv[2]) if len(sys.argv) > 2 else 3
data = None
if src.startswith('http'):
    import urllib.request
    req = urllib.request.Request(src, headers={'User-Agent': 'Mozilla/5.0'})
    data = urllib.request.urlopen(req, timeout=15).read()
elif os.path.exists(src):
    data = open(src, 'rb').read()
if not data:
    print('[ERR] 图片来源为空'); sys.exit(1)
print(f'[*] 图片 {len(data)} bytes, md5={__import__("hashlib").md5(data).hexdigest()[:12]}')

try:
    import ddddocr
except ImportError:
    print('[ERR] 未安装 ddddocr: pip install ddddocr'); sys.exit(1)

det = ddddocr.DdddOcr(show_ad=False)
results = []

# 管线1：原图直识
try:
    results.append(('raw', det.classification(data)))
except Exception:
    pass

try:
    from PIL import Image
    img = Image.open(io.BytesIO(data)).convert('L')
    import numpy as np
    arr = np.array(img)
    # 管线2：二值化（阈值 128 / 160 / 100）
    for th in (128, 160, 100):
        b = (arr > th).astype('uint8') * 255
        bi = Image.fromarray(b.astype('uint8'))
        buf = io.BytesIO(); bi.save(buf, format='PNG')
        try:
            results.append((f'bin{th}', det.classification(buf.getvalue())))
        except Exception:
            pass
    # 管线3：2x 放大 + 二值化
    big = img.resize((img.width * 2, img.height * 2), Image.LANCZOS)
    barr = (np.array(big) > 140).astype('uint8') * 255
    bi2 = Image.fromarray(barr.astype('uint8'))
    buf2 = io.BytesIO(); bi2.save(buf2, format='PNG')
    results.append(('bin2x', det.classification(buf2.getvalue())))
except ImportError:
    print('[*] 无 PIL/numpy，跳过增强管线')

print('[*] 管线结果:', results)
valid = [r for _, r in results if r and len(r) >= 3]
if not valid:
    print('[FAIL] 无有效识别'); sys.exit(1)
# 位级投票
first = valid[0]
pos_votes = []
for i in range(min(len(v) for v in valid)):
    col = [v[i] for v in valid]
    top = max(set(col), key=col.count)
    agree = col.count(top) / len(col)
    pos_votes.append((i, top, agree))
consensus = ''.join(t for _, t, _ in pos_votes)
print(f'[VOTE] 位级共识: {consensus}')
cands = [consensus]
for i, ch, ag in pos_votes:
    if ag < 0.9:
        alts = [v[i] for v in valid if len(v) > i and v[i] != ch]
        for a in set(alts):
            c = consensus[:i] + a + consensus[i + 1:]
            if c not in cands:
                cands.append(c)
print(f'[CANDS] 候选集(k={len(cands)}): {cands}')
print(f'[USE] 首选: {cands[0]}；错码不消耗验证码时按序试后续候选')
