#!/bin/bash
# Installs the Mac or Linux agent with the one-line command, the way an owner would.
# For throwaway machines only: it installs a service that runs as root.
# usage: test-install.sh AGENTS BIN
#   AGENTS holds homestead-agent-macos or homestead-agent-linux. BIN holds homestead-server and homestead.
set -euo pipefail
agents=$(cd "$1" && pwd); bin=$(cd "$2" && pwd)
data=$(mktemp -d); url=http://127.0.0.1:8744; os=$(uname -s)
fail() { echo "FAIL: $*"; tail -20 "$data/server.log"; exit 1; }

HOMESTEAD_DATA_DIR=$data HOMESTEAD_BIND=127.0.0.1 HOMESTEAD_PUBLIC_URLS=https://127.0.0.1:8743 \
  HOMESTEAD_BUNDLED_AGENTS_DIR=$agents HOMESTEAD_HEALTH_SCHEDULE=off HOMESTEAD_CHECK_FOR_UPDATES=off \
  "$bin/homestead-server" >"$data/server.log" 2>&1 &
trap 'kill $! 2>/dev/null || true; sudo homestead-agent uninstall --purge >/dev/null 2>&1 || true' EXIT
for _ in $(seq 30); do curl -fsS $url/health >/dev/null 2>&1 && break; sleep 1; done
export HOMESTEAD_SERVER=https://127.0.0.1:8743
HOMESTEAD_ADMIN_TOKEN=$(cat "$data/admin.token"); HOMESTEAD_TLS_SHA256=$(cat "$data/certs/server.sha256")
export HOMESTEAD_ADMIN_TOKEN HOMESTEAD_TLS_SHA256
cli() { "$bin/homestead" "$@"; }
online() { cli list | grep -c ' online ' || true; }
wait_online() { for _ in $(seq 40); do [ "$(online)" = 1 ] && return; sleep 1; done; fail "the agent did not connect $1"; }
machine_id() { sudo homestead-agent status | sed -n 's/.*Machine ID: *//p'; }

if curl -fsSL $url/install.sh | bash; then fail "installed without root"; fi

curl -fsSL $url/install.sh | sudo bash -s -- --label "Test machine" | tee "$data/out"
code=$(sed -n 's/^INSTALLED.*must be: //p' "$data/out")
[[ $code =~ ^[0-9A-Z]{4}-[0-9A-Z]{4}$ ]] || fail "the last line has no approval code: '$code'"
sleep 3
[ "$(online)" = 0 ] || fail "connected before it was approved"
cli approve "$code"
wait_online "after it was approved"
cli list | grep -q "Test machine" || fail "the label is missing"
id=$(machine_id); [ -n "$id" ] || fail "no machine ID"

# The file that runs as root must be out of reach of other accounts.
case $os in
  Darwin) program="/Library/Application Support/Homestead/homestead-agent"; owner=$(sudo stat -f '%Su %Lp' "$program") ;;
  Linux) program=/usr/local/bin/homestead-agent; owner=$(stat -c '%U %a' "$program") ;;
esac
[ "$owner" = "root 755" ] || fail "$program is '$owner'"
if [ "$os" = Darwin ]; then
  if ls "$(dirname "$program")" 2>/dev/null; then fail "an ordinary account can open the agent's folder"; fi
  grep -qF "<string>$program</string>" /Library/LaunchDaemons/homestead-agent.plist || fail "the service runs another file"
fi

# The server cannot run commands on it.
if cli exec "$id" 'echo reached'; then fail "a command was accepted"; fi

# It restarts after a crash.
sudo pkill -9 -f "[h]omestead-agent run" || fail "the agent is not running"
sleep 2; wait_online "after it was killed"

# Installing again keeps the identity and needs no approval.
curl -fsSL $url/install.sh | sudo bash | tee "$data/out"
grep -qx "REGISTERED." "$data/out" || fail "installing again did not end with REGISTERED"
[ "$(machine_id)" = "$id" ] || fail "installing again changed the machine ID"
wait_online "after installing again"

sudo homestead-agent uninstall --purge
for left in "$program" /usr/local/bin/homestead-agent /Library/LaunchDaemons/homestead-agent.plist \
  "/Library/Application Support/Homestead" /etc/systemd/system/homestead-agent.service /var/lib/homestead; do
  if sudo test -e "$left" || sudo test -L "$left"; then fail "uninstall left $left"; fi
done
if pgrep -f "homestead-agent run"; then fail "the agent still runs after uninstall"; fi
echo "OK: installed, approved, restarted, installed again, and removed on $os"
