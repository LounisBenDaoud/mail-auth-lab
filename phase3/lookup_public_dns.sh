#!/usr/bin/env bash
#
# Phase 3 - read-only DNS inspection of public domains.
#
# Uses `dig` from the attacker container: CoreDNS forwards queries for names
# outside victim.test / attacker.test to 1.1.1.1.  Nothing is sent to these
# domains - these are lookups only.
#
# Usage (from the project root):
#     ./phase3/lookup_public_dns.sh
#     ./phase3/lookup_public_dns.sh gmail.com google.com example.com
#
# Save the output to a file for the report:
#     ./phase3/lookup_public_dns.sh | tee phase3/dns_lookups.txt

set -u
cd "$(dirname "$0")/.." || exit 1

DOMAINS="$*"
[ -n "$DOMAINS" ] || DOMAINS="gmail.com google.com microsoft.com paypal.com example.com"

for DOMAIN in $DOMAINS; do
    echo "================================================================"
    echo "===== $DOMAIN ====="
    echo "================================================================"

    echo "--- SPF (TXT @) ---"
    docker compose exec -T attacker dig +short TXT "$DOMAIN" \
        | grep -i 'v=spf1' || echo "(aucun enregistrement SPF)"

    echo "--- DMARC (_dmarc) ---"
    docker compose exec -T attacker dig +short TXT "_dmarc.$DOMAIN" \
        | grep -i 'v=dmarc1' || echo "(aucun enregistrement DMARC)"

    echo "--- DKIM (selecteurs courants) ---"
    found=0
    for SELECTOR in google s1 s2 selector1 selector2 default dkim k1 mx; do
        VALUE=$(docker compose exec -T attacker dig +short TXT \
                "${SELECTOR}._domainkey.$DOMAIN" 2>/dev/null | grep -i 'v=DKIM1' || true)
        if [ -n "$VALUE" ]; then
            echo "  $SELECTOR._domainkey.$DOMAIN -> ${VALUE:0:90}..."
            found=1
        fi
    done
    [ "$found" -eq 1 ] || echo "  (aucun selecteur courant trouve - DKIM peut utiliser un selecteur dynamique)"

    echo
done
