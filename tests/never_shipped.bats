#!/usr/bin/env bats
# SPDX-FileCopyrightText: 2026 Bojan Čekrlić
# SPDX-License-Identifier: MPL-2.0
#
# LICENSING_NEVER_SHIPPED: a dependency the repository says never reaches what
# it distributes. It stays in the scan and the inventory and leaves the verdict,
# DENY included. Off by default, and off means the gate is what it always was:
#   - unset or empty, a deny-listed dev dependency fails exactly as before
#   - a name it matches is not judged, and is counted, named and inventoried
#   - a name it does not match goes through ALLOW, DENY and review unchanged
#   - `init` offers it commented out, never set

# shellcheck disable=SC2034 # EXTRA_ENV is read by licensing() in helpers.bash, which `load` sources.
load helpers

POLICY='LICENSING_SCAN_TARGET="dir:."
LICENSING_ALLOW=(MIT Apache-2.0)
LICENSING_DENY=(GPL-3.0-only)
LICENSING_SELF_NAMES=(root)
'

setup() {
  new_repo
  put .licensing.conf "$POLICY"
  # One runtime dependency and three dev tools: a deny-listed test runner, a
  # second deny-listed tool nobody declares, and one whose licence the policy
  # does not cover. No lockfile, so the install preflight has nothing to check.
  put package.json '{ "name": "root", "version": "0.0.0",
  "dependencies": { "runtime-dep": "1.0.0" },
  "devDependencies": { "@cucumber/cucumber": "11.0.0", "gpl-linter": "3.0.0", "odd-tool": "1.0.0" } }'
  put node_modules/runtime-dep/package.json '{ "name": "runtime-dep", "version": "1.0.0", "license": "MIT" }'
  put node_modules/@cucumber/cucumber/package.json '{ "name": "@cucumber/cucumber", "version": "11.0.0", "license": "GPL-3.0-only" }'
  put node_modules/gpl-linter/package.json '{ "name": "gpl-linter", "version": "3.0.0", "license": "GPL-3.0-only" }'
  put node_modules/odd-tool/package.json '{ "name": "odd-tool", "version": "1.0.0", "license": "WTFPL" }'
  EXTRA_ENV=(LICENSING_CACHE=0)
}

never_shipped() { put .licensing.conf "${POLICY}LICENSING_NEVER_SHIPPED=($*)
"; }

deps_check() { licensing check --only deps --mode full "$@"; }

@test "without the setting a deny-listed dev dependency fails as it always has" {
  deps_check
  [ "$status" -eq 1 ]
  [[ "$output" == *"DENY"*"@cucumber/cucumber@11.0.0"* ]] || false
  [[ "$output" == *"DENY"*"gpl-linter@3.0.0"* ]] || false
  [[ "$output" == *"REVIEW"*"odd-tool@1.0.0"* ]] || false
  [[ "$output" == *"✗ 2 deny-listed, 1 unreviewed, out of 4 component(s) gated."* ]] || false
  [[ "$output" != *"declared never shipped in"* ]] || false

  # Set but empty is the same policy as unset.
  never_shipped ""
  deps_check
  [ "$status" -eq 1 ]
  [[ "$output" == *"✗ 2 deny-listed, 1 unreviewed, out of 4 component(s) gated."* ]] || false
}

@test "a dependency declared never shipped is not judged, deny-listed or not" {
  never_shipped '"@cucumber/*" gpl-linter odd-tool'
  EXTRA_ENV=(LICENSING_CACHE=0 LICENSING_VERBOSE=1)
  deps_check
  [ "$status" -eq 0 ]
  [[ "$output" == *"✓ 4 component(s) gated, all outbound-compatible, 3 declared never shipped and not judged (2 under a deny-listed licence)"* ]] || false
  # --verbose names each one, with the licence it was not judged on.
  [[ "$output" == *"not judged: npm @cucumber/cucumber@11.0.0 — GPL-3.0-only (deny-listed: GPL-3.0-only)"* ]] || false
  [[ "$output" == *"not judged: npm gpl-linter@3.0.0 — GPL-3.0-only"* ]] || false
  [[ "$output" == *"not judged: npm odd-tool@1.0.0 — WTFPL"* ]] || false
}

@test "a dependency declared never shipped stays in the inventory" {
  never_shipped '"@cucumber/*"'
  licensing check --only deps --mode full --components
  [[ "$output" == *"@cucumber/cucumber@11.0.0"* ]] || false
  [[ "$output" == *"GPL-3.0-only"* ]] || false

  deps_check --porcelain
  [[ "$output" == *$'pair\tGPL-3.0-only\tcomponent\t@cucumber/cucumber\t11.0.0\tnpm'* ]] || false
  [[ "$output" == *$'nevershipped\tnpm\t@cucumber/cucumber\t11.0.0\tGPL-3.0-only\t'* ]] || false
  # No finding for it; the undeclared one still has its own.
  [[ "$output" != *$'finding\tDENY\tnpm\t@cucumber/cucumber'* ]] || false
  [[ "$output" == *$'finding\tDENY\tnpm\tgpl-linter\t3.0.0'* ]] || false
}

@test "a name the setting does not match is gated as before" {
  never_shipped '"@cucumber/*"'
  deps_check
  [ "$status" -eq 1 ]
  [[ "$output" != *"@cucumber/cucumber@11.0.0"* ]] || false
  [[ "$output" == *"DENY"*"gpl-linter@3.0.0"* ]] || false
  [[ "$output" == *"REVIEW"*"odd-tool@1.0.0"* ]] || false
  [[ "$output" == *"✗ 1 deny-listed, 1 unreviewed, out of 4 component(s) gated."* ]] || false
  [[ "$output" == *"1 of them declared never shipped in .licensing.conf (LICENSING_NEVER_SHIPPED) and not judged"* ]] || false

  # Anchored at both ends, as LICENSING_SELF_NAMES is: a prefix is not a match.
  never_shipped 'gpl'
  deps_check
  [ "$status" -eq 1 ]
  [[ "$output" == *"DENY"*"gpl-linter@3.0.0"* ]] || false
  [[ "$output" != *"declared never shipped in"* ]] || false
}

@test "a failing run names the setting among the ways to say a thing is not shipped" {
  deps_check
  [ "$status" -eq 1 ]
  [[ "$output" == *'LICENSING_NEVER_SHIPPED=("@cucumber/*")'* ]] || false
}

@test "init offers the setting commented out and never sets it" {
  rm "$ROOT/.licensing.conf"
  licensing init
  [ "$status" -eq 0 ]
  grep -q '^# LICENSING_NEVER_SHIPPED=' "$ROOT/.licensing.conf"
  run grep -c '^LICENSING_NEVER_SHIPPED=' "$ROOT/.licensing.conf"
  [ "$output" = "0" ]
  grep -q 'LICENSING_NEVER_SHIPPED' "$ROOT/.license-exceptions.txt"
}
