#!/bin/bash
# Monitor the worker fleet's diagnostic log and results.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
FLEET_FILE="${FLEET_FILE:-$HERE/fleet.txt}"
. "$HERE/ssh_common.sh"
WORKERS=()
while IFS= read -r ip; do
    case "$ip" in ''|'#'*) continue ;; esac
    WORKERS+=("$ip")
done < "$FLEET_FILE"
echo "╔════════════════════════════════════════════════════════════╗"
echo "║  WORDPRESS BRUTER - DIAGNOSTIC MONITOR                     ║"
echo "╚════════════════════════════════════════════════════════════╝"
echo ""

for WORKER in "${WORKERS[@]}"; do
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    echo "Worker: $WORKER"
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    echo ""

    ssh_cmd "$WORKER" "
        echo '📊 SUMMARY:'
        echo ''
        echo -n '  progress: '; wc -l < /opt/wp-bruter/progress.txt 2>/dev/null
        echo -n '  marker:   '; awk -F= '\$1=="state"{s=\$2} \$1=="done"{d=\$2} \$1=="total"{t=\$2} \$1=="pct"{p=\$2} \$1=="phase"{ph=\$2} \$1=="workers"{w=\$2} \$1=="avg_ms"{a=\$2} \$1=="load"{l=\$2} \$1=="requests"{r=\$2} \$1=="errors"{e=\$2} END{printf \"%s %s/%s (%s%%)\" \" phase=%s workers=%s avg=%sms load=%s req=%s err=%s\\n\", s, d, t, p, ph, w, a, l, r, e}' /opt/wp-bruter/status.txt 2>/dev/null || echo '-'
        echo -n '  shard:    '; cat /root/wordpress.s* 2>/dev/null | wc -l
        echo -n '  creds:    '; wc -l < /opt/wp-bruter/creds.txt 2>/dev/null
        echo -n '  results:  '; wc -l < /opt/wp-bruter/results.txt 2>/dev/null
        echo ''
        echo '  last outcomes:'
        awk -F'\t' 'NF>1 && $2 != "verified_success"' /opt/wp-bruter/progress.txt 2>/dev/null | tail -20 | cut -f2 | sort | uniq -c | sed 's/^/    /'
        echo ''
        echo '📈 Recent activity (debug.log):'
        tail -10 /opt/wp-bruter/debug.log 2>/dev/null | sed 's/^/  /'
        echo ''
        echo '⚠️  Common issues (whole log):'
        echo -n '  BLOCKED: '; grep -c '\] BLOCKED |' /opt/wp-bruter/debug.log 2>/dev/null
        echo -n '  ATTEMPT: '; grep -c '\] HTTP |' /opt/wp-bruter/debug.log 2>/dev/null
        echo -n '  WAF:     '; grep -c '\] WAF |' /opt/wp-bruter/debug.log 2>/dev/null
        echo -n '  NET_ERR: '; grep -c '\] NET_ERR |' /opt/wp-bruter/debug.log 2>/dev/null
        echo -n '  dropped: '; grep -c "\[DIAG\] dropped" /opt/wp-bruter/debug.log 2>/dev/null
        echo ''
        echo '  log size (MB):'; echo \$(( \$(stat -c%s /opt/wp-bruter/debug.log 2>/dev/null || echo 0) / 1048576 ))
        echo ''
        echo 'Process status:'
        pgrep -ax wp-bruter | head -1 | sed 's/^/  /' || echo '  (not running)'
    " 2>/dev/null

    echo ""
done

echo "╔════════════════════════════════════════════════════════════╗"
echo "║  END OF REPORT                                             ║"
echo "╚════════════════════════════════════════════════════════════╝"
