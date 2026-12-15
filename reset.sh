#!/usr/bin/env bash
#
# reset.sh  --  put the laboratory back to its committed state after a run.
#
# A full ./run_all.sh rewrites evidence/ (new timestamps, new message ids) and
# fills mail/. This undoes that and stops the containers:
#
#     ./reset.sh              do it
#     ./reset.sh --dry        show what would happen
#
# It does not delete keys/ (use tools/gen_keys.py --force to rotate them) and
# it does not touch files you changed outside evidence/ and mail/.

set -u
cd "$(dirname "$0")" || exit 1

DRY_RUN=""
case "${1:-}" in
    --dry)     DRY_RUN=1 ;;
    -h|--help) sed -n '2,12p' "$0"; exit 0 ;;
    "")        ;;
    *)         echo "Unknown option: $1"; exit 1 ;;
esac

run() {
    if [ -n "$DRY_RUN" ]; then
        echo "  [dry] $*"
        return 0
    fi
    echo "  $*"
    "$@"
}

echo "=== Stopping the containers ==="
run docker compose down

echo ""
echo "=== Restoring evidence/ ==="
if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    run git checkout -- evidence/
    if [ -n "$DRY_RUN" ]; then
        echo "  [dry] git clean -fdq evidence/"
    else
        git clean -fdq evidence/
    fi
else
    echo "  not a git checkout: evidence/ left untouched"
fi

echo ""
echo "=== Clearing the mail spool ==="
run rm -f mail/inbox/*.eml mail/quarantine/*.eml mail/rejected/*.eml
echo "  mail/outgoing is kept for the scenario 8 replay"

echo ""
echo "=== Removing the generated bundle ==="
run rm -rf deliverables

echo ""
echo "=== Done ==="
if [ -n "$DRY_RUN" ]; then
    echo "(dry run - nothing changed)"
fi
exit 0
