#!/usr/bin/env bash
# Rate-based rule: burst above 100 requests per 5 minutes from one IP, then show the block once WAF engages (takes up to ~1 minute).
set -uo pipefail
D="${DOMAIN:-cap8.giovannibwayo.site}"
echo "== Burst: 600 requests, 30 in parallel"
seq 1 600 | xargs -P 30 -I{} curl -s -o /dev/null -w '%{http_code}\n' --max-time 15 "https://$D/health" | sort | uniq -c
for i in 1 2 3 4 5 6; do
  c=$(curl -s -o /dev/null -w '%{http_code}' --max-time 15 "https://$D/health")
  echo "probe $i after burst: GET /health -> $c"
  [ "$c" = 403 ] && break; sleep 15
done
echo "== 20 more requests while blocked"
for i in $(seq 1 20); do curl -s -o /dev/null -w '%{http_code}\n' --max-time 15 "https://$D/health"; done | sort | uniq -c
