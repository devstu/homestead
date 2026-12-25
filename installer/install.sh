#!/bin/bash
# Homestead agent installer for Linux (x86_64 with systemd).
#
#   curl -fsSL https://YOUR-SERVER/install.sh | sudo bash
#   curl -fsSL https://YOUR-SERVER/install.sh | sudo bash -s -- --label "Server closet"
#
# Running it again updates the agent and keeps the machine's identity and settings.
set -euo pipefail

server_urls='__HOMESTEAD_SERVER_URLS__'
download_url='__HOMESTEAD_DOWNLOAD_URL__'
agent_sha256='__HOMESTEAD_AGENT_SHA256__'
tls_sha256='__HOMESTEAD_TLS_SHA256__'
enroll_token='__HOMESTEAD_ENROLL_TOKEN__'
agent=/usr/local/bin/homestead-agent
tmp=''

die() {
    echo "ERROR: $*" >&2
    exit 1
}

# Everything runs from main, called on the last line, so a cut-off download does nothing.
main() {
    local args=(install --no-ssh)
    while [ $# -gt 0 ]; do
        case $1 in
            --label)
                [ -n "${2:-}" ] || die "--label needs a value"
                args+=(--label "$2")
                shift 2
                ;;
            *) die "unknown option: $1" ;;
        esac
    done

    [ "$(uname -s)" = Linux ] || die "this installer is for Linux"
    [ "$(uname -m)" = x86_64 ] || die "the Linux agent is built for x86_64, and this machine is $(uname -m)"
    [ -d /run/systemd/system ] || die "this machine does not use systemd"
    [ "$(id -u)" -eq 0 ] || die "run this as root (put sudo before bash)"

    echo "[1/2] Downloading the agent from $download_url"
    tmp=$(mktemp /usr/local/bin/.homestead-agent.XXXXXX)
    trap 'rm -f "$tmp"' EXIT
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL -o "$tmp" "$download_url"
    else
        wget -qO "$tmp" "$download_url"
    fi
    echo "$agent_sha256  $tmp" | sha256sum -c --status || die "the download failed its SHA-256 check"
    chmod 755 "$tmp"
    mv -f "$tmp" "$agent"

    echo "[2/2] Enrolling this machine and starting the service"
    local url urls
    IFS=, read -ra urls <<<"$server_urls"
    for url in "${urls[@]}"; do args+=(--server "$url"); done
    local output
    output=$("$agent" "${args[@]}" --tls-sha256 "$tls_sha256" --token "$enroll_token" | tee /dev/stderr)

    echo
    if [[ $("$agent" status) == *"Remote commands: on"* ]]; then
        echo "Remote commands are on here. To turn them off: sudo homestead-agent remote-commands off"
    else
        echo "Homestead can read this machine's status and install OS updates, but not run other commands."
        echo "To allow those too: sudo homestead-agent remote-commands on"
    fi
    echo "To remove the agent later: sudo homestead-agent uninstall --purge"
    if [[ $output == *"Approval code: "* ]]; then
        output=${output##*Approval code: }
        echo "INSTALLED. Now approve this machine in the dashboard. Its code there must be: ${output%%$'\n'*}"
    else
        echo "REGISTERED."
    fi
}

main "$@"
