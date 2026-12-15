#!/usr/bin/env bash
#
# run_all.sh  --  Phase 2, all twelve captures, in the required order.
#
# Handles the bookkeeping that is easy to get wrong by hand:
#   * writes .env and recreates the receiver when AUTH_MODE changes,
#   * rewrites the victim DMARC record and bumps the SOA serial,
#   * restarts CoreDNS and verifies the new record with dig,
#   * preserves the scenario-4 original for the scenario-8 replay,
#   * runs capture.sh for every scenario.
#
# Usage (Git Bash / WSL, from the project root):
#     ./run_all.sh              run everything
#     ./run_all.sh --from 7     start at scenario 7 (7, 7a, 7b, 7c...)
#     ./run_all.sh --only 7     run scenario 7 only (7a, 7b, 7c included)
#     ./run_all.sh --dry        show the plan without running anything
#
# Windows note: Git Bash rewrites arguments that start with "/" into Windows
# paths ("/keys/x.pem" becomes "C:/Program Files/Git/keys/x.pem") before
# Docker ever sees them. MSYS_NO_PATHCONV=1 below disables that, which is what
# makes "--key /keys/victim_private.pem" reach the container intact.

export MSYS_NO_PATHCONV=1
export MSYS2_ARG_CONV_EXCL='*'

set -u
cd "$(dirname "$0")" || exit 1

START_NUM=1
END_NUM=10
DRY_RUN=""
while [ $# -gt 0 ]; do
    case "$1" in
        --dry)     DRY_RUN=1 ;;
        --from)    START_NUM=${2:-1}; shift ;;
        --from=*)  START_NUM=${1#--from=} ;;
        --only)    START_NUM=${2:-1}; END_NUM=$START_NUM; shift ;;
        --only=*)  START_NUM=${1#--only=}; END_NUM=$START_NUM ;;
        -h|--help) sed -n '2,21p' "$0"; exit 0 ;;
        *)         echo "Unknown option: $1"; exit 1 ;;
    esac
    shift
done

# Python is used for tools/set_dmarc.py (scenario 7) and for the summary at
# the end. On Windows, `python3` is often the Microsoft Store stub, which
# exists but prints "Python was not found" and exits non-zero - so we test it
# for real.
PY=""
for candidate in python3 python py; do
    if command -v "$candidate" >/dev/null 2>&1 &&
       "$candidate" -c "print(1)" 2>/dev/null | grep -q 1; then
        PY="$candidate"
        break
    fi
done

echo "=== Phase 2 runner (scenarios $START_NUM to $END_NUM) ==="
[ -n "$PY" ] && echo "Python detected: $PY" || echo "No usable Python on PATH (summary will be skipped)"

run() {
    if [ -n "$DRY_RUN" ]; then
        echo "  [dry] $*"
        return 0
    fi
    echo ""
    echo ">>> $*"
    "$@"
}

set_mode() {
    local mode="$1"

    if [ -n "$DRY_RUN" ]; then
        echo "  [dry] echo AUTH_MODE=$mode > .env; docker compose up -d --force-recreate receiver"
        return 0
    fi

    echo "AUTH_MODE=$mode" > .env
    run docker compose up -d --force-recreate receiver
    sleep 3
    docker compose exec -T receiver sh -c 'echo "    receiver AUTH_MODE = $AUTH_MODE"'
}

set_dmarc() {
    local policy="$1"
    local serial="$2"
    local zone="dns/zones/victim.test.db"

    if [ -n "$DRY_RUN" ]; then
        echo "  [dry] tools/set_dmarc.py $policy $serial"
        return 0
    fi

    # One implementation only: tools/set_dmarc.py, which preflight tests.
    if [ -z "$PY" ]; then
        echo "ERROR: scenario 7 needs Python on PATH (python3, python or py)"
        echo "       for tools/set_dmarc.py; the DMARC policy cannot be"
        echo "       rewritten without it."
        exit 1
    fi
    run "$PY" tools/set_dmarc.py "$policy" "$serial"

    echo "    zone: $(grep -m1 '_dmarc IN TXT' "$zone")"
    echo "    SOA serial: $(grep -m1 -E '^[[:space:]]+[0-9]{10}[[:space:]]*$' "$zone" | tr -d ' ')"

    run docker compose restart dns
    sleep 3
    docker compose exec -T attacker dig +short TXT _dmarc.victim.test \
        | sed 's/^/    _dmarc.victim.test => /'
}

[ -n "$DRY_RUN" ] || docker compose up -d --build

scenario() {
    local n="$1"
    [ "$n" -ge "$START_NUM" ] && [ "$n" -le "$END_NUM" ]
}

# ---------------------------------------------------------------- scenarios
if scenario 1; then
    echo ""
    echo "=== Scenario 1 : no protection, forged From ==="
    set_mode none
    run ./capture.sh 01_no_protection \
        docker compose exec attacker python send.py \
        --envelope-from attacker@attacker.test \
        --header-from ceo@victim.test \
        --subject "Urgent payment request" \
        --body "Please process this payment immediately."
fi

if scenario 2; then
    echo ""
    echo "=== Scenario 2 : SPF failure ==="
    set_mode spf
    run ./capture.sh 02_spf_fail \
        docker compose exec attacker python send.py \
        --envelope-from alice@victim.test \
        --header-from ceo@victim.test
fi

if scenario 3; then
    echo ""
    echo "=== Scenario 3 : SPF pass with a spoofed From ==="
    run ./capture.sh 03_spf_pass_spoofed \
        docker compose exec attacker python send.py \
        --envelope-from attacker@attacker.test \
        --header-from ceo@victim.test \
        --subject "Invoice approval"
fi

if scenario 4; then
    echo ""
    echo "=== Scenario 4 : valid DKIM signature ==="
    set_mode dkim
    run ./capture.sh 04_valid_dkim \
        docker compose exec legit python send.py \
        --envelope-from alice@victim.test \
        --header-from alice@victim.test \
        --dkim-domain victim.test \
        --selector selector1 \
        --key /keys/victim_private.pem

    # Keep the pristine original for scenario 8 - but only if it is really
    # a signed message, otherwise the replay would prove nothing.
    if [ -n "$DRY_RUN" ]; then
        echo "  [dry] copy newest signed mail/outgoing/*.eml -> scenario04_valid_dkim.eml"
    else
        ORIGINAL=""
        while IFS= read -r candidate; do
            if grep -aq "^DKIM-Signature:" "$candidate"; then
                ORIGINAL="$candidate"
                break
            fi
        done < <(ls -t mail/outgoing/*.eml 2>/dev/null)
        if [ -n "$ORIGINAL" ]; then
            cp "$ORIGINAL" mail/outgoing/scenario04_valid_dkim.eml
            echo "Scenario 4 original saved as mail/outgoing/scenario04_valid_dkim.eml"
            echo "(from $ORIGINAL)"
        else
            echo "WARNING: no DKIM-signed message in mail/outgoing."
            echo "         Scenario 8 will be skipped. Check scenario 4 first."
            rm -f mail/outgoing/scenario04_valid_dkim.eml
        fi
    fi
fi

if scenario 5; then
    echo ""
    echo "=== Scenario 5 : DKIM body tampered after signing ==="
    run ./capture.sh 05_dkim_tampered \
        docker compose exec legit python send.py \
        --envelope-from alice@victim.test \
        --header-from alice@victim.test \
        --dkim-domain victim.test \
        --selector selector1 \
        --key /keys/victim_private.pem \
        --tamper
fi

if scenario 6; then
    echo ""
    echo "=== Scenario 6 : valid DKIM signed by the attacker domain ==="
    run ./capture.sh 06_attacker_dkim \
        docker compose exec attacker python send.py \
        --envelope-from attacker@attacker.test \
        --header-from ceo@victim.test \
        --dkim-domain attacker.test \
        --selector selector1 \
        --key /keys/attacker_private.pem
fi

if scenario 7; then
    echo ""
    echo "=== Scenario 7 : DMARC policies (same attack, three policies) ==="
    set_mode dmarc

    echo ""
    echo "--- 7a: p=none ---"
    set_dmarc none 2026121402
    run ./capture.sh 07a_dmarc_none \
        docker compose exec attacker python send.py \
        --envelope-from attacker@attacker.test \
        --header-from ceo@victim.test \
        --dkim-domain attacker.test \
        --selector selector1 \
        --key /keys/attacker_private.pem

    echo ""
    echo "--- 7b: p=quarantine ---"
    set_dmarc quarantine 2026121403
    run ./capture.sh 07b_dmarc_quarantine \
        docker compose exec attacker python send.py \
        --envelope-from attacker@attacker.test \
        --header-from ceo@victim.test \
        --dkim-domain attacker.test \
        --selector selector1 \
        --key /keys/attacker_private.pem

    echo ""
    echo "--- 7c: p=reject ---"
    set_dmarc reject 2026121404
    run ./capture.sh 07c_dmarc_reject \
        docker compose exec attacker python send.py \
        --envelope-from attacker@attacker.test \
        --header-from ceo@victim.test \
        --dkim-domain attacker.test \
        --selector selector1 \
        --key /keys/attacker_private.pem
fi

if scenario 8; then
    echo ""
    echo "=== Scenario 8 : replay of the scenario-4 original ==="
    if [ -n "$DRY_RUN" ]; then
        echo "  [dry] replay mail/outgoing/scenario04_valid_dkim.eml"
    elif [ ! -f mail/outgoing/scenario04_valid_dkim.eml ]; then
        echo "SKIPPED 8: mail/outgoing/scenario04_valid_dkim.eml not found."
        echo "Run scenario 4 first (./run_all.sh --from 4)."
    else
        run ./capture.sh 08_replay \
            docker compose exec attacker python send.py \
            --replay /mail/outgoing/scenario04_valid_dkim.eml \
            --envelope-from alice@victim.test \
            --to replay@receiver.test
    fi
fi

if scenario 9; then
    echo ""
    echo "=== Scenario 9 : forwarding via 172.28.0.20 ==="
    run ./capture.sh 09_forwarding \
        docker compose exec legit python send.py \
        --envelope-from alice@victim.test \
        --header-from alice@victim.test \
        --dkim-domain victim.test \
        --selector selector1 \
        --key /keys/victim_private.pem \
        --via 172.28.0.20
fi

if scenario 10; then
    echo ""
    echo "=== Scenario 10 : everything correctly configured ==="
    run ./capture.sh 10_all_correct \
        docker compose exec legit python send.py \
        --envelope-from alice@victim.test \
        --header-from alice@victim.test \
        --dkim-domain victim.test \
        --selector selector1 \
        --key /keys/victim_private.pem
fi

echo ""
echo "=== Done ==="
if [ -n "$DRY_RUN" ]; then
    echo "(dry run - nothing executed)"
elif [ -n "$PY" ]; then
    "$PY" tools/summarize.py || true
else
    echo "Summary skipped (no Python). Ask Claude to run tools/summarize.py."
fi
