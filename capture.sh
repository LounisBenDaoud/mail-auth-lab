#!/usr/bin/env bash
#
# capture.sh SCENARIO_NAME command [args...]
#
# Runs one experiment and saves its full evidence trail in
# evidence/phase2/<SCENARIO_NAME>/:
#
#   meta.txt            scenario name, timestamp, AUTH_MODE, DMARC policy, ps
#   dns.txt             dig output for every record the scenario depends on
#   command.txt         the exact command, shell-quoted
#   command-output.txt  stdout/stderr of the command
#   exit-status.txt     exit status (non-zero when the sender is rejected)
#   receiver.log        ONLY the receiver log lines produced by this run
#   inbox/ quarantine/ rejected/   the delivered .eml files
#
# mail/outgoing/ is never cleared: that is where the pristine originals
# live, and scenario 8 replays one of them.

set -u

# Git Bash rewrites arguments that start with "/" into Windows paths before
# Docker sees them. Disable that so "--key /keys/x.pem" and
# "--replay /mail/outgoing/x.eml" reach the container intact.
export MSYS_NO_PATHCONV=1
export MSYS2_ARG_CONV_EXCL='*'

if [ "$#" -lt 2 ]; then
    echo "Usage: ./capture.sh SCENARIO_NAME command [arguments...]"
    exit 1
fi

NAME="$1"
shift

DIR="evidence/phase2/$NAME"

mkdir -p "$DIR"

# Remember how many receiver log lines already exist so we only keep the
# ones this scenario produces. Without this, 07b/07c would contain 07a's
# lines too (the receiver container is only recreated when AUTH_MODE changes).
LOG_BASELINE=$(docker compose logs --no-color receiver 2>/dev/null | wc -l)

# Clear the runtime inboxes only. /mail/outgoing keeps its originals.
rm -f mail/inbox/*.eml mail/quarantine/*.eml mail/rejected/*.eml

{
    printf '$ '
    printf '%q ' "$@"
    printf '\n'
} > "$DIR/command.txt"

# Scenario metadata: what the receiver was actually configured to do.
{
    echo "# Scenario          : $NAME"
    echo "# Captured (host)   : $(date '+%Y-%m-%d %H:%M:%S %Z' 2>/dev/null || date)"
    echo "# AUTH_MODE in .env : $(grep -m1 '^AUTH_MODE=' .env 2>/dev/null || echo 'not found')"
    echo "# DMARC policy      : $(grep -m1 '_dmarc' dns/zones/victim.test.db 2>/dev/null || echo 'not found')"
    echo "# SOA serial        : $(grep -m1 -E '^[[:space:]]+[0-9]{10}[[:space:]]*$' dns/zones/victim.test.db 2>/dev/null || echo 'not found')"
    echo
    echo "# Receiver containers report:"
    docker compose exec -T receiver sh -c 'echo "  AUTH_MODE (read by receiver.py) = $AUTH_MODE"' 2>/dev/null || echo "  (receiver not reachable)"
    echo
    echo "# docker compose ps:"
    docker compose ps 2>/dev/null
} > "$DIR/meta.txt" 2>&1

# DNS records the scenario depends on.
{
    for DOMAIN in victim.test attacker.test; do
        echo "===== $DOMAIN SPF ====="
        docker compose exec -T attacker dig +noall +answer TXT "$DOMAIN"

        echo "===== $DOMAIN DKIM ====="
        docker compose exec -T attacker dig +noall +answer TXT "selector1._domainkey.$DOMAIN"

        echo "===== $DOMAIN DMARC ====="
        docker compose exec -T attacker dig +noall +answer TXT "_dmarc.$DOMAIN"
    done
} > "$DIR/dns.txt" 2>&1

# Run the experiment.
"$@" 2>&1 | tee "$DIR/command-output.txt"

STATUS=${PIPESTATUS[0]}

echo "$STATUS" > "$DIR/exit-status.txt"

# Only the log lines produced by this run.
docker compose logs --no-color receiver 2>/dev/null \
    | tail -n +"$((LOG_BASELINE + 1))" > "$DIR/receiver.log"

# Raw messages as they were stored by the receiver.
for FOLDER in inbox quarantine rejected; do

    mkdir -p "$DIR/$FOLDER"

done

# Drop messages from an earlier run of the same scenario before copying.
rm -f "$DIR"/inbox/*.eml "$DIR"/quarantine/*.eml "$DIR"/rejected/*.eml

for FOLDER in inbox quarantine rejected; do

    cp mail/"$FOLDER"/*.eml "$DIR/$FOLDER/" 2>/dev/null || true

done

echo ""
echo "Evidence saved in: $DIR"
echo "Command exit status: $STATUS"
