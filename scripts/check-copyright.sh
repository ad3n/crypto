#!/bin/sh
# SPDX-FileCopyrightText: 2026 Contributors to the Eclipse KeyPont project
# SPDX-License-Identifier: MIT
#
# Fails when a copyright notice drifts, or when a file that can carry one does not
# carry its expected holder.
#
# crypto11 has two eras — work Thales Group wrote before contributing the project to
# the Eclipse Foundation, and work since — so the holder set is closed rather than
# singular, and the vendored `internal/pool` adds its own upstream holders. A notice
# that is not one of the forms below is drift even when it names the same people: "©"
# against "(c)", a re-added "Copyright" prefix, "maintainers" or "authors" against
# "Contributors", a renamed umbrella. The exact phrasing is what a downstream summary
# quotes (https://www.eclipse.org/projects/handbook/#ip-copyright-headers), and the tag
# form is the one the REUSE FAQ recommends
# (https://reuse.software/faq/#standard-copyright).
#
# Checked:
#
#   1. every SPDX-FileCopyrightText tag names one of the known holders;
#   2. upstream files carry the Eclipse KeyPont notice, so
#      new work is tied to the Foundation even where a file also credits Thales Group
#      or the vendored upstream. Fork-only files retain their own attribution.
#
# Not checked: the prose "Copyright (c) …" form, which `make reuse` already pins to
# `LICENSES/` with `cmp`, and licence texts, which stay verbatim.
#
# Requirements: git. No token, no network.

set -eu

cd "$(dirname "$0")/.."

holder='2026 Contributors to the Eclipse KeyPont project'

# Files that cannot carry the holder inline, and why. Keep this list short and
# justified: a new entry means a file whose own tooling cannot be annotated, and it
# needs either an SPDX tag, a `.license` sidecar, or a REUSE.toml annotation instead.
exempt='.go-version
go.sum
crypto11.config.json.template
LICENSE
LICENSES/Apache-2.0.txt
LICENSES/MIT.txt
internal/pool/LICENSE'

allowed=$(mktemp)
trap 'rm -f "$allowed"' EXIT

cat >"$allowed" <<'EOF'
2017 Google Inc.
2026 The crypto11 Contributors
2026 Contributors to the Eclipse KeyPont project
2026 Thales Group
2026 Thales Group and the crypto11 Contributors
EOF

status=0

# 1. The closed set of notices. REUSE.toml is the declaration table, not a notice:
# its entries repeat the same holders in TOML syntax.
drifting=$(git grep -n -E '^[[:blank:]]*[#*/;-]*[[:blank:]]*SPDX-FileCopyrightText:' -- . ':!REUSE.toml' 2>/dev/null |
    awk -v list="$allowed" '
        BEGIN { while ((getline line < list) > 0) ok[line] = 1 }
        {
            notice = $0
            sub(/^[^:]+:[0-9]+:/, "", notice)
            sub(/^[[:blank:]]*[#*\/;-]*[[:blank:]]*/, "", notice)
            sub(/^SPDX-FileCopyrightText:[[:blank:]]*/, "", notice)
            if (!(notice in ok)) print $0
        }' || true)

if [ -n "$drifting" ]; then
    echo "copyright notice(s) outside the holders crypto11 uses:"
    printf '%s\n' "$drifting" | sed 's/^/  /'
    echo
    echo "known holders:"
    sed 's/^/  /' "$allowed"
    status=1
fi

# 2. The KeyPont holder, present everywhere a notice fits.
is_exempt() {
    printf '%s\n' "$exempt" | grep -qxF "$1"
}

check_holders() {
    while read -r file; do
        is_exempt "$file" && continue
        expected=$holder
        case "$file" in
            attribute_hex_amd64.go|attribute_hex_amd64.s|attribute_hex_generic.go|close_benchmark_test.go|close_registration_test.go)
                expected='2026 The crypto11 Contributors' ;;
            # Fork-only files attributed to aden in REUSE.toml, checked by reuse lint.
            AGENTS.md|MIGRATION_VALIDATION.md|PERFORMANCE_VALIDATION.md|attributes_benchmark_test.go|\
            attributes_string_test.go|common_benchmark_test.go|keys_benchmark_test.go|lookup_benchmark_test.go|\
            lookup_test.go|migration_benchmark_test.go|migration_test.go|pqc_benchmark_test.go|\
            scripts/check-consumer.sh|signing_benchmark_test.go|symmetric_benchmark_test.go|\
            testdata/consumer_test.go|internal/pool/reuse_benchmark_test.go)
                continue ;;
        esac
        grep -qF "$expected" "$file" 2>/dev/null || echo "$file"
    done
}
missing=$(git ls-files | check_holders)

if [ -n "$missing" ]; then
    echo "file(s) missing the expected copyright notice:"
    printf '%s\n' "$missing" | sed 's/^/  /'
    echo
    echo "add the tag, a .license sidecar, or a REUSE.toml annotation — docs/licensing.md,"
    echo "\"Who is named, and why some headers carry two holder lines\"."
    status=1
fi

if [ "$status" -eq 0 ]; then
    echo "copyright notices name the known holders, and inline notices match the expected holders"
fi

exit "$status"
