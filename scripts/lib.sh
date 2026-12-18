# Sourced by scripts/*.sh.

target_dir() {
    cargo metadata --format-version 1 --no-deps \
        | rg -o '"target_directory":"[^"]*"' \
        | cut -d'"' -f4
}

# What a gate checked: the commit, every change to it, untracked files and
# the toolchain.
tree_state() {
    {
        git rev-parse HEAD 2>/dev/null || true
        git diff HEAD --binary 2>/dev/null || true
        git ls-files -coz --exclude-standard | xargs -0r sha256sum
        rustc -vV
        uname -m
    } | sha256sum | cut -c1-16
}

# $1: gate, $2: tree_state from the start of its run. Records the pass for
# scripts/status.sh, unless the tree changed while the gate ran.
record_pass() {
    local dir
    dir="$(target_dir)/gate-stamps"
    if [[ "$(tree_state)" != "$2" ]]; then
        echo "$1: the tree changed during the run, so no pass is recorded" >&2
        return
    fi
    mkdir -p "$dir"
    printf '%s %s\n' "$2" "$(date -u +%FT%TZ)" >"$dir/$1"
}

# tools/gate's checkers: `gate COMMAND ARG...`.
gate() {
    python3 -I tools/gate "$@"
}
