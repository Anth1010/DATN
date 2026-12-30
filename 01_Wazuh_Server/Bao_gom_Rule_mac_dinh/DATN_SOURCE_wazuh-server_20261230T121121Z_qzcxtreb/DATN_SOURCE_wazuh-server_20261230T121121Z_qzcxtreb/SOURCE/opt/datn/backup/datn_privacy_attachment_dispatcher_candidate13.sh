#!/bin/bash
set -Eeuo pipefail
umask 077

QUEUE="/var/lib/datn-privacy-attachment/requests"
PROCESSING="/var/lib/datn-privacy-attachment/processing"

WORKER="/opt/datn/backup/privacy_attachment_worker_v7_candidate13.py"

EXPECTED="ba8e0691af8051bc64ba8f337a2d95c6366fca3b9744d33a0f332f2edd75ee37"

for directory in "$QUEUE" "$PROCESSING"; do
    if [[ ! -d "$directory" || -L "$directory" ]]; then
        echo "INVALID_DIRECTORY=$directory" >&2
        exit 1
    fi
done

WAZUH_GID="$(/usr/bin/getent group wazuh | /usr/bin/cut -d: -f3)"

[[ -n "$WAZUH_GID" ]]

[[ "$(/usr/bin/stat -c '%u:%g:%a' "$QUEUE")" \
    == "0:${WAZUH_GID}:1770" ]]

[[ "$(/usr/bin/stat -c '%u:%g:%a' "$PROCESSING")" \
    == "0:0:700" ]]

[[ -f "$WORKER" && ! -L "$WORKER" ]]

[[ "$(/usr/bin/stat -c '%u:%g:%a:%h' "$WORKER")" \
    == "0:0:600:1" ]]

ACTUAL="$(/usr/bin/sha256sum "$WORKER" | /usr/bin/awk '{print $1}')"

[[ "$ACTUAL" == "$EXPECTED" ]]

PENDING=$(
    /usr/bin/find "$QUEUE" "$PROCESSING" \
        -mindepth 1 \
        -maxdepth 1 \
        -regextype posix-extended \
        -regex '.*/[0-9]+\.[0-9]+\.json' \
        -print -quit
)

if [[ -z "$PENDING" ]]; then
    echo "NO_PENDING_REQUESTS=YES"
    exit 0
fi

echo "PENDING_REQUESTS=YES"
echo "WORKER=CANDIDATE13"

exec /usr/bin/python3 "$WORKER" --send
