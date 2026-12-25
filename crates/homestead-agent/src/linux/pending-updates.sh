# Print the number of pending updates from the local package cache. Does not use the network.
export LC_ALL=C
if command -v apt-get >/dev/null 2>&1; then
    out=$(apt-get -s -o Debug::NoLocking=true --with-new-pkgs upgrade 2>/dev/null) || exit 1
    printf '%s\n' "$out" | grep -c '^Inst ' || true
elif command -v dnf >/dev/null 2>&1; then
    code=0
    out=$(dnf -q -C check-update 2>/dev/null) || code=$?
    [ "$code" -eq 0 ] || [ "$code" -eq 100 ] || exit 1
    printf '%s\n' "$out" | sed '/^Obsoleting/,$d' | awk 'NF == 3' | wc -l
else
    exit 1
fi
