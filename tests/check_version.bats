#!/usr/bin/env bats
# SPDX-FileCopyrightText: 2026 Bojan Čekrlić
# SPDX-License-Identifier: MPL-2.0
#
# scripts/check-version.sh compares README.md's pinned rev with the tag of the
# README it reads. On a tagged HEAD with README.md edited since, the edit is the
# next release's bump, and it is not the tagged README.

load helpers

# readme <version>: README.md pinning <version>, the way the real one does.
readme() {
  put README.md "    rev: $1
"
}

commit() {
  git -C "$ROOT" add -A
  git -C "$ROOT" -c user.name=t -c user.email=t@example.com commit -qm "$1"
}

check() {
  run bash "$ROOT/scripts/check-version.sh" "$@"
}

setup() {
  new_repo
  mkdir -p "$ROOT/scripts"
  cp "${BATS_TEST_DIRNAME}/../scripts/check-version.sh" "$ROOT/scripts/"
  readme v1.0.0
  commit "release"
  git -C "$ROOT" tag v1.0.0
}

@test "on the tag, a README pinning the tag passes" {
  check
  [ "$status" -eq 0 ]
  [[ "$output" == *"(tag v1.0.0)"* ]] || false
}

@test "on the tag, the next release's README bump passes, staged or not" {
  readme v1.0.1
  check
  [ "$status" -eq 0 ]
  git -C "$ROOT" add README.md
  check
  [ "$status" -eq 0 ]
}

@test "a tag on a commit whose README pins another version fails" {
  readme v1.0.1
  commit "forgot the README"
  git -C "$ROOT" tag v1.0.2
  check
  [ "$status" -eq 1 ]
  [[ "$output" == *"tag 'v1.0.2' but README.md tells users to pin 'v1.0.1'"* ]] || false
}

@test "a tag given as an argument is checked whatever the working tree holds" {
  readme v1.0.1
  check v1.0.0
  [ "$status" -eq 1 ]
}
