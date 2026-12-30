#!/usr/bin/env bash
set -Eeuo pipefail

BACKUP="/var/backups/datn-soc-cutover/20261124T034848Z"
STAGE="/opt/datn/soc-correlation/staging/t39-25-v6-candidate3"
C_DIR="/etc/systemd/system/datn-soc-correlation.service.d"
P_DIR="/etc/systemd/system/datn-soc-alert-publisher.service.d"
C_OVERRIDE="$C_DIR/90-datn-t39-25.conf"
P_OVERRIDE="$P_DIR/90-datn-t39-25.conf"
PREPARED=0
COMMITTED=0

cleanup_on_exit() {
    local rc=$?
    trap - EXIT
    if [ "$PREPARED" = 1 ] && [ "$COMMITTED" = 0 ]; then
        echo "CUTOVER_FAILED_ROLLBACK_ATTEMPTED=YES"
        systemctl stop datn-soc-correlation.timer datn-soc-alert-publisher.timer 2>/dev/null || true
        rm -f -- "$C_OVERRIDE" "$P_OVERRIDE"
        systemctl daemon-reload || true
        systemctl start datn-soc-correlation.timer datn-soc-alert-publisher.timer || true
        echo "ROLLBACK_TIMER_CORRELATION=$(systemctl is-active datn-soc-correlation.timer || true)"
        echo "ROLLBACK_TIMER_PUBLISHER=$(systemctl is-active datn-soc-alert-publisher.timer || true)"
    fi
    exit "$rc"
}
trap cleanup_on_exit EXIT

echo '========== 1. PRE-CUTOVER GUARDS =========='
[ "$(hostname -s)" = wazuh-server ] || { echo 'ABORT=WRONG_MACHINE'; exit 1; }
[ "$(id -u)" = 0 ] || { echo 'ABORT=ROOT_REQUIRED'; exit 1; }
[ -d "$BACKUP" ] && [ ! -L "$BACKUP" ] || { echo 'ABORT=BACKUP_MISSING'; exit 1; }
[ "$(stat -c '%u:%a' "$BACKUP")" = '0:700' ] || { echo 'ABORT=BACKUP_UNSAFE'; exit 1; }
[ -f "$BACKUP/manifest.json" ] || { echo 'ABORT=MANIFEST_MISSING'; exit 1; }

cmp -s "$BACKUP/correlation.service" /etc/systemd/system/datn-soc-correlation.service || { echo 'ABORT=CORRELATION_UNIT_CHANGED'; exit 1; }
cmp -s "$BACKUP/publisher.service" /etc/systemd/system/datn-soc-alert-publisher.service || { echo 'ABORT=PUBLISHER_UNIT_CHANGED'; exit 1; }
cmp -s "$BACKUP/correlation.timer" /etc/systemd/system/datn-soc-correlation.timer || { echo 'ABORT=CORRELATION_TIMER_CHANGED'; exit 1; }
cmp -s "$BACKUP/publisher.timer" /etc/systemd/system/datn-soc-alert-publisher.timer || { echo 'ABORT=PUBLISHER_TIMER_CHANGED'; exit 1; }
cmp -s "$BACKUP/correlation.jsonl" /var/ossec/logs/datn-multistage-correlation.jsonl || { echo 'ABORT=JSONL_CHANGED_SINCE_BACKUP'; exit 1; }

printf '%s  %s\n' \
 '90b94aca461472dbf385d2b3ae8fee800c6b46682051bac88c716862d5385472' "$STAGE/datn_soc_correlator_v5.py" \
 'c6c881e0ceb981ad200c0c7abf46fd16eca7182d1d1feb8221001b5e42b89441' "$STAGE/datn_soc_publisher_v6.py" | sha256sum -c -

systemctl is-active --quiet wazuh-manager.service || { echo 'ABORT=WAZUH_MANAGER_INACTIVE'; exit 1; }
systemctl is-active --quiet datn-soc-correlation.timer || { echo 'ABORT=CORRELATION_TIMER_INACTIVE'; exit 1; }
systemctl is-active --quiet datn-soc-alert-publisher.timer || { echo 'ABORT=PUBLISHER_TIMER_INACTIVE'; exit 1; }

for dir in "$C_DIR" "$P_DIR"; do
    [ ! -L "$dir" ] || { echo 'ABORT=OVERRIDE_DIR_SYMLINK'; exit 1; }
    if [ -d "$dir" ] && find "$dir" -maxdepth 1 -name '*.conf' -print -quit | grep -q .; then
        echo "ABORT=PREEXISTING_DROPIN:$dir"; exit 1
    fi
done
[ ! -e "$C_OVERRIDE" ] && [ ! -L "$C_OVERRIDE" ] || { echo 'ABORT=CORRELATION_OVERRIDE_EXISTS'; exit 1; }
[ ! -e "$P_OVERRIDE" ] && [ ! -L "$P_OVERRIDE" ] || { echo 'ABORT=PUBLISHER_OVERRIDE_EXISTS'; exit 1; }

python3 -I -B - <<'PY'
import json
from pathlib import Path
root=Path('/var/ossec/datn-incidents/auto')
files=sorted(root.glob('DATN_AUTO_*.json'))
if len(files)!=1:
    raise SystemExit('ABORT=INCIDENT_COUNT_CHANGED')
for p in files:
    if p.is_symlink() or json.loads(p.read_bytes()).get('schema_version') != 'datn-soc-auto-v4':
        raise SystemExit('ABORT=UNEXPECTED_INCIDENT_SCHEMA')
print('LEGACY_INCIDENT_BASELINE=PASS')
PY

echo 'PRE_CUTOVER_GUARDS=PASS'
PREPARED=1

echo '========== 2. STOP ONLY SOC TIMERS =========='
systemctl stop datn-soc-correlation.timer datn-soc-alert-publisher.timer
for unit in datn-soc-correlation.service datn-soc-alert-publisher.service; do
    if systemctl is-active --quiet "$unit"; then echo "ABORT=ONESHOT_STILL_RUNNING:$unit"; exit 1; fi
done

echo '========== 3. INSTALL TWO DROP-INS =========='
install -d -o root -g root -m 0755 "$C_DIR" "$P_DIR"
umask 022
cat > "$C_OVERRIDE" <<'EOF'
[Service]
ExecStart=
ExecStart=/usr/bin/python3 -I -B /opt/datn/soc-correlation/staging/t39-25-v6-candidate3/datn_soc_correlator_v5.py --run
ReadWritePaths=/var/lib/datn-soc-correlation
EOF
cat > "$P_OVERRIDE" <<'EOF'
[Service]
ExecStart=
ExecStart=/usr/bin/python3 -I -B /opt/datn/soc-correlation/staging/t39-25-v6-candidate3/datn_soc_publisher_v6.py --run
EOF
chmod 0644 "$C_OVERRIDE" "$P_OVERRIDE"
systemctl daemon-reload

C_EFFECTIVE="$(systemctl show datn-soc-correlation.service -p ExecStart --value)"
P_EFFECTIVE="$(systemctl show datn-soc-alert-publisher.service -p ExecStart --value)"
C_RW="$(systemctl show datn-soc-correlation.service -p ReadWritePaths --value)"
[[ "$C_EFFECTIVE" == *"$STAGE/datn_soc_correlator_v5.py --run"* ]] || { echo 'ABORT=CORRELATOR_BINDING_WRONG'; exit 1; }
[[ "$P_EFFECTIVE" == *"$STAGE/datn_soc_publisher_v6.py --run"* ]] || { echo 'ABORT=PUBLISHER_BINDING_WRONG'; exit 1; }
[[ "$C_RW" == *'/var/lib/datn-soc-correlation'* ]] || { echo 'ABORT=PENDING_STATE_NOT_WRITABLE'; exit 1; }

echo 'SYSTEMD_CUTOVER_BINDING=PASS'
echo 'PENDING_CHECKPOINT_SANDBOX=CONFIGURED'

echo '========== 4. RECHECK DRY-RUN =========='
python3 -I -B "$STAGE/datn_soc_correlator_v5.py" --live-dry-run
python3 -I -B "$STAGE/datn_soc_publisher_v6.py" --dry-run

echo '========== 5. RESTART TIMERS =========='
systemctl start datn-soc-correlation.timer datn-soc-alert-publisher.timer
systemctl is-active --quiet datn-soc-correlation.timer
systemctl is-active --quiet datn-soc-alert-publisher.timer
COMMITTED=1
trap - EXIT

echo 'CUTOVER_DROPINS_INSTALLED=YES'
echo 'SOC_TIMERS_ACTIVE=YES'
echo 'WAZUH_MANAGER_RESTARTED=NO'
echo 'EVIDENCE_MODIFIED=NO'
echo 'PRODUCTION_JSONL_DIRECT_WRITE=NO'
echo 'LIVE_E2E_TESTED=NO'
echo 'T39_25_CUTOVER_CONFIGURATION=PASS'
