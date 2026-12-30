#!/bin/bash
set -Eeuo pipefail
umask 077

QUEUE="/var/lib/datn-privacy-attachment/requests"
PROCESSING="/var/lib/datn-privacy-attachment/processing"

WORKER="/opt/datn/backup/privacy_attachment_worker_v7_candidate16.py"

EXPECTED="7bcca5515f9ac2972b1e600037e7c13d5243b49b2c778f487c1ef4b380734f40"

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
echo "WORKER=CANDIDATE16"

exec /usr/bin/python3 "$WORKER" --send
