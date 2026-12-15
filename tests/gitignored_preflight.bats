#!/usr/bin/env bats
# SPDX-FileCopyrightText: 2026 Bojan Čekrlić
# SPDX-License-Identifier: MPL-2.0
#
# The install preflight skips the manifests git ignores, as the scan does. A
# tool's download cache inside the tree (an Ansible collection under .ansible/,
# a vendored SDK under .cache/) carries manifests of its own, and demanding an
# install for each stopped every commit with exit 2 over files no commit holds.
#
# Three Gradle manifests, none installed:
#   app/                 tracked                      MUST be reported
#   ignored-but-added/   matches .gitignore, tracked  MUST be reported
#   .cache/tool/         gitignored                   MUST NOT be reported
# A tracked file is the repository's whatever .gitignore says, so the second is
# the control that the filter asks git, not the pattern list.

# shellcheck disable=SC2034 # EXTRA_ENV is read by licensing() in helpers.bash, which `load` sources.
load helpers

GRADLE='dependencies { implementation("androidx.annotation:annotation:1.9.1") }
'

setup() {
  new_repo
  EXTRA_ENV=(LICENSING_CACHE=0)
  put .licensing.conf 'LICENSING_SCAN_TARGET="dir:."
LICENSING_ALLOW=(MIT Apache-2.0)
LICENSING_DENY=(GPL-3.0-only)
'
  put .gitignore '.cache/
ignored-but-added/
'
  put app/build.gradle.kts "$GRADLE"
  put ignored-but-added/build.gradle.kts "$GRADLE"
  put .cache/tool/build.gradle.kts "$GRADLE"
  git -C "$ROOT" add -f ignored-but-added/build.gradle.kts
}

@test "the preflight skips gitignored manifests and keeps tracked ones" {
  licensing check --only deps --mode full
  [ "$status" -eq 2 ]
  [[ "$output" == *"app/build.gradle.kts"* ]] || false
  [[ "$output" == *"ignored-but-added/build.gradle.kts"* ]] || false
  [[ "$output" == *"in 2 location(s)"* ]] || false
  [[ "$output" != *".cache/tool"* ]] || false
}

@test "LICENSING_EXCLUDE_GITIGNORED=0 puts gitignored manifests back in the preflight" {
  put .licensing.conf 'LICENSING_SCAN_TARGET="dir:."
LICENSING_ALLOW=(MIT Apache-2.0)
LICENSING_DENY=(GPL-3.0-only)
LICENSING_EXCLUDE_GITIGNORED=0
'
  licensing check --only deps --mode full
  [ "$status" -eq 2 ]
  [[ "$output" == *".cache/tool/build.gradle.kts"* ]] || false
  [[ "$output" == *"in 3 location(s)"* ]] || false
}
