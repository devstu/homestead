#!/bin/bash
# Homestead agent installer for Macs and for Linux (x86_64 with systemd).
#
#   curl -fsSL https://YOUR-SERVER/install.sh | sudo bash
#   curl -fsSL https://YOUR-SERVER/install.sh | sudo bash -s -- --label "Server closet"
#
# Running it again updates the agent and keeps the machine's identity and settings.
# Macs come with bash 3.2, so nothing newer may be used here.
set -euo pipefail

server_urls='__HOMESTEAD_SERVER_URLS__'
downloads='__HOMESTEAD_DOWNLOADS__'
linux_sha256='__HOMESTEAD_LINUX_SHA256__'
macos_sha256='__HOMESTEAD_MACOS_SHA256__'
tls_sha256='__HOMESTEAD_TLS_SHA256__'
enroll_token='__HOMESTEAD_ENROLL_TOKEN__'
command_path=/usr/local/bin/homestead-agent
tmp=''

die() {
    echo "ERROR: $*" >&2
    exit 1
}

sha256_of() {
    if [ "$os" = Darwin ]; then /usr/bin/shasum -a 256 "$1"; else sha256sum "$1"; fi | cut -d' ' -f1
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

    local file expected folder
    os=$(uname -s)
    case $os in
        Linux)
            [ "$(uname -m)" = x86_64 ] || die "the Linux agent is built for x86_64, and this machine is $(uname -m)"
            [ -d /run/systemd/system ] || die "this machine does not use systemd"
            file=homestead-agent-linux
            expected=$linux_sha256
            folder=/usr/local/bin
            ;;
        Darwin)
            file=homestead-agent-macos
            expected=$macos_sha256
            # Homebrew gives /usr/local/bin to an ordinary user on some Macs. That user could then replace a
            # program that runs as root, so the agent lives in its own folder, which only root can open.
            folder="/Library/Application Support/Homestead"
            ;;
        *) die "this installer is for Macs and Linux; on Windows, use install.ps1" ;;
    esac
    [ -n "$expected" ] || die "this Homestead server has no agent for this kind of machine"
    [ "$(id -u)" -eq 0 ] || die "run this as root (put sudo before bash)"

    echo "[1/2] Downloading the agent from $downloads/$file"
    if [ "$os" = Darwin ]; then
        mkdir -p "$folder"
        chmod 700 "$folder"
    fi
    local agent=$folder/homestead-agent
    tmp=$(mktemp "$folder/.homestead-agent.XXXXXX")
    trap 'rm -f "$tmp"' EXIT
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL -o "$tmp" "$downloads/$file"
    else
        wget -qO "$tmp" "$downloads/$file"
    fi
    [ "$(sha256_of "$tmp")" = "$expected" ] || die "the download failed its SHA-256 check"
    chmod 755 "$tmp"
    mv -f "$tmp" "$agent"

    echo "[2/2] Enrolling this machine and starting the service"
    local url urls
    IFS=, read -ra urls <<<"$server_urls"
    for url in "${urls[@]}"; do args+=(--server "$url"); done
    local output
    output=$("$agent" "${args[@]}" --tls-sha256 "$tls_sha256" --token "$enroll_token" | tee /dev/stderr)

    echo
    if [ "$os" = Darwin ]; then
        # Only so that people can type "homestead-agent". The service does not use it.
        mkdir -p "${command_path%/*}"
        ln -sfn "$agent" "$command_path"
        echo "Homestead can read this Mac's status and nothing else."
    elif [[ $("$agent" status) == *"Remote commands: on"* ]]; then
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
