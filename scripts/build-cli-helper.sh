#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/macos-toolchain.sh
mkdir -p target/debug
"$KEEPY_SWIFTC" -swift-version 5 -warnings-as-errors -sdk "$SDKROOT" -target "$(uname -m)-apple-macosx14.0" -module-cache-path "$KEEPY_SWIFT_MODULE_CACHE" macos/Helpers/Pasteboard.swift -o target/debug/keepy-pasteboard
