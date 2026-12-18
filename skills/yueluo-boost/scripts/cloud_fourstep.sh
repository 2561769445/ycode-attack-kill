#!/bin/bash
# cloud_fourstep.sh <bucket-endpoint-url> — 云存储四步验证+深化（marker 清场）
# 用法: bash cloud_fourstep.sh https://bucket.obs.cn-east-219.myhuaweicloud.com
B="${1%/}"
M=".probe-$(date +%s)-$RANDOM"
[ -z "$B" ] && { echo "usage: $0 <bucket-url>"; exit 1; }
echo "==== [1] 匿名列举 ===="
L1=$(curl -s -m 15 "$B/?list-type=2&max-keys=30")
echo "$L1" | head -c 800; echo
echo "$L1" | grep -qi 'AccessDenied\|NoSuchBucket' && echo "==> 判定: 拒绝/不存在（区分两者：NoSuchBucket=不存在，AccessDenied=有东西）"
echo "==== [2] 写入 marker ===="
C1=$(curl -s -X PUT --data-binary "pentest-marker" "$B/$M.txt" -w "%{http_code}")
echo "PUT -> $C1"
echo "==== [3] 读回 ===="
C2=$(curl -s "$B/$M.txt" -w "|%{http_code}")
echo "GET -> $C2"
echo "==== [4] 删除 + 复核清场 ===="
C3=$(curl -s -X DELETE "$B/$M.txt" -w "%{http_code}")
C4=$(curl -s -o /dev/null -w "%{http_code}" "$B/$M.txt")
echo "DEL -> $C3 | 复核 -> $C4"
echo "==== 判定 ===="
if [ "$C1" = 200 ] && [ "$C4" = 404 ]; then echo "任意读写删闭环 = CRITICAL（marker $M 已清场）"
elif [ "$C1" = 200 ]; then echo "任意写 = HIGH"
elif echo "$L1" | grep -q Key; then echo "匿名列举 = HIGH（数据泄露面）"
else echo "匿名不可读写"
fi
echo "==== [深化] 策略/ACL/版本 ===="
for q in "?acl" "?policy" "?versions&max-keys=10" "?uploads"; do
  echo "--- $q"; curl -s -m 10 "$B/$q" | head -c 300; echo
done
echo "==== [深化] keys 高价值甄别 ===="
curl -s "$B/?list-type=2&max-keys=1000" | grep -oE '<Key>[^<]+</Key>' | sed 's/<[^>]*>//g' | grep -iE 'backup|dump|sql|conf|env|key|password|secret|db|log|id_rsa|wallet' | head -20
