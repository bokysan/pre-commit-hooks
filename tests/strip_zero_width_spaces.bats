#!/usr/bin/env bats
# SPDX-FileCopyrightText: 2026 Bojan Čekrlić
# SPDX-License-Identifier: MPL-2.0
#
# strip-zero-width-spaces.py deletes U+200B and nothing else, in place, and
# leaves every file without one byte for byte as it was.

setup() {
  HOOK="${BATS_TEST_DIRNAME}/../strip-zero-width-spaces.py"
  DIR="$(mktemp -d)"
}

teardown() {
  rm -rf "$DIR"
}

@test "removes U+200B from .md, .typ and .sol content, exits 1 and names the files" {
  printf 'long\xe2\x80\x8burl\xe2\x80\x8b\n' > "$DIR/a.md"
  printf '#let x = "a\xe2\x80\x8bb"\n' > "$DIR/b.typ"
  printf '// SPDX\xe2\x80\x8b\ncontract C {}' > "$DIR/c.sol"
  run python3 "$HOOK" "$DIR/a.md" "$DIR/b.typ" "$DIR/c.sol"
  [ "$status" -eq 1 ]
  [[ "$output" == *"a.md"* && "$output" == *"b.typ"* && "$output" == *"c.sol"* ]] || false
  [ "$(cat "$DIR/a.md")" = "longurl" ]
  [ "$(cat "$DIR/b.typ")" = '#let x = "ab"' ]
  # The missing final newline of c.sol stays missing.
  [ "$(od -An -c "$DIR/c.sol" | tr -d ' \n')" = '//SPDX\ncontractC{}' ]
}

@test "leaves ZWNJ, ZWJ, word joiner and a leading BOM" {
  printf '\xef\xbb\xbfa\xe2\x80\x8cb\xe2\x80\x8dc\xe2\x81\xa0d\xe2\x80\x8be\n' > "$DIR/k.md"
  run python3 "$HOOK" "$DIR/k.md"
  [ "$status" -eq 1 ]
  printf '\xef\xbb\xbfa\xe2\x80\x8cb\xe2\x80\x8dc\xe2\x81\xa0de\n' > "$DIR/want"
  cmp "$DIR/k.md" "$DIR/want"
}

@test "keeps CRLF line endings" {
  printf 'a\xe2\x80\x8b\r\nb\r\n' > "$DIR/w.txt"
  run python3 "$HOOK" "$DIR/w.txt"
  [ "$status" -eq 1 ]
  printf 'a\r\nb\r\n' > "$DIR/want"
  cmp "$DIR/w.txt" "$DIR/want"
}

@test "a file without U+200B is not rewritten: same bytes, exit 0" {
  printf 'plain \xe2\x80\x8d text\r\nno final newline' > "$DIR/p.md"
  cp "$DIR/p.md" "$DIR/copy"
  chmod 444 "$DIR/p.md"   # a rewrite would fail with a warning on a read-only file
  run python3 "$HOOK" "$DIR/p.md"
  [ "$status" -eq 0 ]
  [ -z "$output" ]
  cmp "$DIR/p.md" "$DIR/copy"
}

@test "a binary file is left untouched" {
  printf '\x89PNG\r\n\x1a\n\xff\xfe\xe2\x80\x8b\x00\x01' > "$DIR/i.png"
  cp "$DIR/i.png" "$DIR/copy"
  run python3 "$HOOK" "$DIR/i.png"
  [ "$status" -eq 0 ]
  [[ "$output" == *"not UTF-8"* ]] || false
  cmp "$DIR/i.png" "$DIR/copy"
}
