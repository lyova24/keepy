#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/macos-toolchain.sh
bash scripts/build-cli-helper.sh
"$KEEPY_SWIFTC" -swift-version 5 -warnings-as-errors -sdk "$SDKROOT" -target "$(uname -m)-apple-macosx14.0" -module-cache-path "$KEEPY_SWIFT_MODULE_CACHE" macos/Tests/CLIClipboard.swift -o target/cli-clipboard-test
target/cli-clipboard-test "$PWD/target/debug/keepy-cli"
python3 scripts/test-cli-terminal.py target/debug/keepy-cli --clipboard-unavailable "$@"
