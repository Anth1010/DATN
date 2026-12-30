#!/bin/bash
set -euo pipefail

QUEUE="/var/lib/datn-privacy-attachment/requests"
PROCESSING="/var/lib/datn-privacy-attachment/processing"
WORKER="/opt/datn/backup/privacy_attachment_worker_v7_candidate11.py"

for directory in "$QUEUE" "$PROCESSING"; do
    if [[ ! -d "$directory" || -L "$directory" ]]; then
        echo "INVALID_DIRECTORY=$directory" >&2
        exit 1
    fi
done

if ! /usr/bin/find "$QUEUE" "$PROCESSING" \
    -maxdepth 1 -type f \
    -regextype posix-extended \
    -regex '.*/[0-9]+\.[0-9]+\.json' \
    -print -quit | /usr/bin/grep -q .; then

    echo "NO_PENDING_REQUESTS=YES"
    exit 0
fi

echo "PENDING_REQUESTS=YES"
exec /usr/bin/python3 "$WORKER" --send
