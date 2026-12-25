#!/bin/bash
# Check for or install OS updates with apt or dnf.
# Usage: os-update.sh check|install manual|now
#
# Runs as its own systemd unit, so restarting the agent cannot interrupt dpkg or rpm.
set -uo pipefail
action=$1
reboot=$2

export LC_ALL=C DEBIAN_FRONTEND=noninteractive
# needrestart would restart services on its own, which can stop containers. A pending reboot is
# reported instead.
export NEEDRESTART_SUSPEND=1

if command -v apt-get >/dev/null 2>&1; then
    refresh() { apt-get -q update; }
    # "Inst bash [5.2-1] (5.2-2 Ubuntu:26.04 [amd64])" becomes "bash [5.2-1] -> 5.2-2".
    list_updates() {
        apt-get -s --with-new-pkgs upgrade |
            sed -nE 's/^Inst ([^ ]+ (\[[^]]*\] )?)\(([^ ]+).*/\1-> \3/p'
    }
    # Keep locally edited config files. Never remove packages.
    install_updates() {
        apt-get -q -y --with-new-pkgs \
            -o DPkg::Lock::Timeout=300 \
            -o Dpkg::Options::=--force-confdef \
            -o Dpkg::Options::=--force-confold \
            upgrade
    }
    reboot_needed() { [ -e /run/reboot-required ]; }
elif command -v dnf >/dev/null 2>&1; then
    refresh() { dnf -q makecache --refresh; }
    list_updates() {
        local out code=0
        out=$(dnf -q check-update) || code=$?
        # dnf exits with 100 when updates exist.
        [ "$code" -eq 0 ] || [ "$code" -eq 100 ] || return "$code"
        printf '%s\n' "$out" | sed '/^Obsoleting/,$d' | awk 'NF == 3'
    }
    install_updates() { dnf -y upgrade; }
    # Exits with 1 both when a reboot is needed and when the command is missing, so read the text.
    reboot_needed() { [[ $(dnf -q needs-restarting -r 2>/dev/null) == *"Reboot is required"* ]]; }
else
    echo "Neither apt nor dnf is installed." >&2
    exit 1
fi

refresh || exit

if [ "$action" = check ]; then
    pending=$(list_updates) || { echo "Could not list updates." >&2; exit 1; }
    if [ -z "$pending" ]; then
        echo "Up to date."
    else
        printf '%s\n\n%s pending update(s).\n' "$pending" "$(printf '%s\n' "$pending" | wc -l | tr -d ' ')"
    fi
    if reboot_needed; then echo "Reboot required."; fi
    exit 0
fi

install_updates || exit

if ! reboot_needed; then
    echo "Updates installed. No reboot needed."
elif [ "$reboot" = now ]; then
    shutdown -r +1 "Homestead: restarting to finish updates" || exit
    echo "Updates installed. Rebooting in 1 minute."
else
    echo "Updates installed. Reboot required; restart when convenient."
fi
