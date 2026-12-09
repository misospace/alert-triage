#!/usr/bin/env bash
# Fails when a required license notice or source reference is missing or has
# drifted from the artifacts it describes. Runs in CI and before every release.
set -euo pipefail
cd "$(dirname "$0")/.."

fail() {
  echo "licensing: $1" >&2
  exit 1
}

require_file() {
  [ -s "$1" ] || fail "$1 is missing or empty"
}

require_file LICENSE
require_file NOTICE
require_file THIRD-PARTY-LICENSES

grep -q "GNU AFFERO GENERAL PUBLIC LICENSE" LICENSE ||
  fail "LICENSE does not contain the AGPL text"
grep -q "AGPL-3.0-only" NOTICE ||
  fail "NOTICE does not state the project license"

# The inventory in THIRD-PARTY-LICENSES must cover what actually ships.
grep -q "gopkg.in/yaml.v3" THIRD-PARTY-LICENSES ||
  fail "THIRD-PARTY-LICENSES does not cover gopkg.in/yaml.v3"
grep -q "Apache License" THIRD-PARTY-LICENSES ||
  fail "THIRD-PARTY-LICENSES does not cover the Apache License 2.0"
grep -q "Copyright 2009 The Go Authors." THIRD-PARTY-LICENSES ||
  fail "THIRD-PARTY-LICENSES does not cover the Go runtime"

# Cited versions must match the build's pins, in either require form.
mod_ver="$(sed -nE 's/^[[:space:]]*gopkg\.in\/yaml\.v3[[:space:]]+([^[:space:]]+).*$/\1/p; s/^require[[:space:]]+gopkg\.in\/yaml\.v3[[:space:]]+([^[:space:]]+).*$/\1/p' go.mod | head -n1)"
[ -n "$mod_ver" ] || fail "go.mod does not pin gopkg.in/yaml.v3"
grep -q "gopkg.in/yaml.v3 $mod_ver" THIRD-PARTY-LICENSES ||
  fail "THIRD-PARTY-LICENSES cites a yaml.v3 version other than go.mod's ($mod_ver)"

go_ver="$(sed -nE 's|^FROM[[:space:]]+docker[.]io/library/golang:([0-9]+[.][0-9]+[.][0-9]+).*|\1|p' Dockerfile | head -n1)"
[ -n "$go_ver" ] || fail "Dockerfile has no golang builder FROM line"
grep -q "go$go_ver" THIRD-PARTY-LICENSES ||
  fail "THIRD-PARTY-LICENSES does not cite the Go version the image builds with (go$go_ver)"

# AGENTS.md allows only yaml.v3. Any new require entry, direct or "// indirect",
# means the shipped dependency set changed and the inventory is stale.
deps="$(awk '
  /^require[[:space:]]+\($/ { inblock = 1; next }
  /^\)/ { inblock = 0; next }
  inblock && NF { print $1 }
  $1 == "require" && $2 != "" && $2 != "(" { print $2 }
' go.mod | sort -u)"
[ "$deps" = "gopkg.in/yaml.v3" ] ||
  fail "go.mod no longer requires exactly yaml.v3 (direct or indirect); update THIRD-PARTY-LICENSES and NOTICE (found: ${deps:-none})"

# The image must carry the notices and label itself.
grep -q 'org.opencontainers.image.licenses="AGPL-3.0-only"' Dockerfile ||
  fail "Dockerfile does not label the image license"
grep -q 'org.opencontainers.image.source="https://github.com/misospace/alert-triage"' Dockerfile ||
  fail "Dockerfile does not label the image source"
grep -q 'COPY LICENSE NOTICE THIRD-PARTY-LICENSES /usr/share/doc/alert-triage/' Dockerfile ||
  fail "Dockerfile does not bundle the license notices into the image"

# Releases must deliver source pinned to the released revision.
release=".github/workflows/release.yaml"
grep -q 'org.opencontainers.image.source=' "$release" ||
  fail "release workflow does not label the image source"
grep -q 'REVISION=' "$release" ||
  fail "release workflow does not pass the image revision"
grep -q 'git archive' "$release" ||
  fail "release workflow does not attach a revision-pinned source archive"
grep -q 'gh release upload' "$release" ||
  fail "release workflow does not upload the source archive to the existing release"
grep -q 'imagetools inspect' "$release" ||
  fail "release workflow never verifies the published multi-arch manifest"

grep -q 'AGPL-3.0-only' README.md || fail "README does not state the project license"
grep -q 'docs/licensing.md' README.md || fail "README does not link docs/licensing.md"
grep -q 'github.com/misospace/alert-triage' docs/licensing.md ||
  fail "docs/licensing.md does not name the canonical source"

echo "licensing: all checks passed"
