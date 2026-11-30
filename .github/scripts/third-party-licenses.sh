#!/bin/sh
# Prints the license texts of every crate linked into the release binary (all normal dependencies, transitively,
# for the Linux targets released), for shipping alongside it.
set -eu
meta=$(cargo metadata --locked --format-version 1)
cargo tree --locked -e normal --prefix none --format '{p}' \
    --target x86_64-unknown-linux-gnu --target aarch64-unknown-linux-gnu \
    | awk 'NF >= 2 && $1 != "hostroute" {print $1, substr($2, 2)}' | sort -u \
    | while read -r name version; do
        info=$(printf '%s' "$meta" | jq -r --arg n "$name" --arg v "$version" \
            '.packages[] | select(.name == $n and .version == $v) | "\(.license)\t\(.manifest_path)"')
        license=$(printf '%s' "$info" | cut -f1)
        dir=$(dirname "$(printf '%s' "$info" | cut -f2)")
        printf '%s\n%s %s (%s)\n%s\n' "================================================================================" \
            "$name" "$version" "$license" "================================================================================"
        for f in "$dir"/LICENSE* "$dir"/COPYING* "$dir"/NOTICE*; do
            [ -f "$f" ] || continue
            printf '\n--- %s ---\n\n' "$(basename "$f")"
            cat "$f"
        done
        printf '\n'
    done
