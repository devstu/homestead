# Start os-update.sh as a systemd unit and follow its output.
# Usage: SCRIPT LOG ACTION REBOOT_POLICY
script=$1 log=$2 action=$3 reboot=$4
unit=homestead-os-update

if systemctl is-active --quiet "$unit"; then
    echo "An update is already running on this machine." >&2
    exit 1
fi
: > "$log"
systemd-run --quiet --wait --collect --unit="$unit" --property="StandardOutput=file:$log" \
    /bin/bash "$script" "$action" "$reboot" &
runner=$!
tail -n +1 -f --pid="$runner" "$log"
wait "$runner"
