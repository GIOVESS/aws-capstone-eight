#!/usr/bin/env bash
# Scenario 4: application attacks against the ALB (HTTPS). Run from anywhere with curl.
set -uo pipefail
D="${DOMAIN:-cap8.giovannibwayo.site}"
code() { curl -s -o /dev/null -w '%{http_code}' --max-time 15 "$@"; }
echo "== HTTP -> HTTPS redirect"; curl -sI --max-time 15 "http://$D/" | sed -n '1p;/^[Ll]ocation/p'
echo "== TLS certificate"; echo | openssl s_client -connect "$D:443" -servername "$D" 2>/dev/null | openssl x509 -noout -subject -issuer -dates
echo "== Baseline request";      printf 'GET /search?q=shoes                    -> %s\n' "$(code "https://$D/search?q=shoes")"
echo "== SQL injection attempts"
printf "q=1' OR '1'='1                        -> %s\n" "$(code -G --data-urlencode "q=1' OR '1'='1" "https://$D/search")"
printf "q=1; DROP TABLE products;--           -> %s\n" "$(code -G --data-urlencode "q=1; DROP TABLE products;--" "https://$D/search")"
printf "q=' UNION SELECT username,password    -> %s\n" "$(code -G --data-urlencode "q=' UNION SELECT username,password FROM users--" "https://$D/search")"
echo "== XSS attempts"
printf "<script>alert(1)</script>             -> %s\n" "$(code -G --data-urlencode "text=<script>alert(1)</script>" "https://$D/comment")"
printf "<img src=x onerror=alert(1)>          -> %s\n" "$(code -G --data-urlencode "text=<img src=x onerror=alert(1)>" "https://$D/comment")"
echo "== Rate limit: 300 requests from this IP (limit is 100 per 5 minutes)"
for i in $(seq 1 300); do code "https://$D/health"; echo; done | sort | uniq -c
echo "== After the burst"; printf 'GET /health -> %s\n' "$(code "https://$D/health")"
