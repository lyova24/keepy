#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/macos-toolchain.sh
bash scripts/build-cli-helper.sh
"$KEEPY_SWIFTC" -sdk "$SDKROOT" -target "$(uname -m)-apple-macosx14.0" \
  -module-cache-path "$KEEPY_SWIFT_MODULE_CACHE" macos/Tests/ReadTestPasteboard.swift \
  -o target/debug/keepy-test-pasteboard-read
python3 scripts/test-cli-terminal.py target/debug/keepy-cli "$@"
python3 scripts/test-cli-run.py target/debug/keepy-cli

python3 scripts/test-cli-approval.py target/debug/keepy-cli "$@"

python3 scripts/test-cli-grants.py target/debug/keepy-cli "$@"
