#!/bin/bash
# Checks a built image the way a new owner would first use it.
# usage: test-image.sh IMAGE [FOLDER to copy the image's agents into]
set -euo pipefail
image=$1; out=${2:-}; name=homestead-image-test-$$; base=http://127.0.0.1:18744
fail() { echo "FAIL: $*"; docker logs "$name" 2>&1 | tail -20 || true; exit 1; }
trap 'docker rm -fv "$name" >/dev/null 2>&1 || true' EXIT

if message=$(docker run --rm "$image" 2>&1); then fail "started without an address"; fi
grep -q 'HOMESTEAD_PUBLIC_URLS is not set' <<<"$message" || fail "unclear error without an address: $message"

docker run -d --name "$name" -p 127.0.0.1:18744:8744 -e HOMESTEAD_PUBLIC_URLS=https://192.0.2.10:8743 "$image" >/dev/null
for _ in $(seq 30); do curl -fsS "$base/health" >/dev/null 2>&1 && break; sleep 1; done
curl -fsS "$base/health" || fail "not healthy"; echo

work=$(mktemp -d)
for file in install.ps1 install.sh downloads/homestead-agent.exe downloads/homestead-agent-linux downloads/homestead-agent-macos downloads/homestead-setup.zip; do
  curl -fsS "$base/$file" -o "$work/$(basename "$file")" || fail "$file is not served"
done
[ "$(head -c2 "$work/homestead-agent.exe")" = MZ ] || fail "the Windows agent is not a Windows program"
[ "$(head -c4 "$work/homestead-agent-linux" | tail -c3)" = ELF ] || fail "the Linux agent is not a Linux program"
grep -q "$(sha256sum "$work/homestead-agent.exe" | cut -d' ' -f1)" "$work/install.ps1" || fail "install.ps1 has the wrong agent hash"
[ "$(head -c4 "$work/homestead-agent-macos" | xxd -p)" = cafebabe ] || fail "the Mac agent is not a Mac program for both kinds of processor"
grep -q "linux_sha256='$(sha256sum "$work/homestead-agent-linux" | cut -d' ' -f1)'" "$work/install.sh" || fail "install.sh has the wrong Linux agent hash"
grep -q "macos_sha256='$(sha256sum "$work/homestead-agent-macos" | cut -d' ' -f1)'" "$work/install.sh" || fail "install.sh has the wrong Mac agent hash"
grep -qF '$ServerUrls = "https://192.0.2.10:8743"' "$work/install.ps1" || fail "install.ps1 has the wrong server address"
grep -qF '$AuthorizedSshKeys = ""' "$work/install.ps1" || fail "install.ps1 has SSH keys nobody asked for"

docker exec "$name" grep -q '^tokio ' /usr/local/share/homestead/LICENSES.txt || fail "the library licenses are missing"

# The CLI in the image must reach the server with only what is in the data folder.
docker exec "$name" sh -c 'HOMESTEAD_SERVER=https://127.0.0.1:8743 HOMESTEAD_ADMIN_TOKEN=$(cat /data/admin.token) \
  HOMESTEAD_TLS_SHA256=$(cat /data/certs/server.sha256) homestead list' || fail "the CLI cannot reach the server"

# The Unraid template: every setting it passes must exist, and the ones it leaves empty must be harmless.
here=$(cd "$(dirname "$0")" && pwd)
settings=$(docker run --rm "$image" --help)
template_args=()
while IFS=$'\t' read -r type target value; do
  case $type in
    Path) template_args+=(-v "$target") ;;
    Variable)
      grep -qF "[env: $target=" <<<"$settings" || fail "the Unraid template sets $target, which the server does not know"
      [ "$target" != HOMESTEAD_PUBLIC_URLS ] || value=https://192.0.2.10:8743
      template_args+=(-e "$target=$value") ;;
    *) fail "unexpected $type in the Unraid template" ;;
  esac
done < <(python3 -c '
import sys, xml.etree.ElementTree as ET
for c in ET.parse(sys.argv[1]).getroot().iter("Config"):
    print(c.get("Type"), c.get("Target"), c.text or c.get("Default") or "", sep="\t")
' "$here/../unraid/homestead.xml")
[ ${#template_args[@]} -gt 4 ] || fail "could not read the Unraid template"
docker rm -fv "$name" >/dev/null
docker run -d --name "$name" -p 127.0.0.1:18744:8744 "${template_args[@]}" -e HOMESTEAD_ADMIN_TOKEN= -e HOMESTEAD_ENROLLMENT_TOKEN= "$image" >/dev/null
for _ in $(seq 30); do curl -fsS "$base/health" >/dev/null 2>&1 && break; sleep 1; done
curl -fsS "$base/health" >/dev/null || fail "not healthy with the Unraid template's settings"
docker exec "$name" grep -q '^hsa_' /data/admin.token || fail "an empty admin token was accepted"
curl -fsS "$base/install.ps1" | grep -q 'EnrollmentToken = "hse_' || fail "an empty enrollment token was accepted"

[ -z "$out" ] || { mkdir -p "$out"; cp "$work"/homestead-agent.exe "$work"/homestead-agent-linux "$work"/homestead-agent-macos "$out"/; }
echo "OK: $image"
