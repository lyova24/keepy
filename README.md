# Keepy

<img src="icons/wordmark.svg" alt="Keepy" width="280">

[![CI](https://github.com/lyova24/keepy/actions/workflows/ci.yml/badge.svg)](https://github.com/lyova24/keepy/actions/workflows/ci.yml)
[![Documentation](https://github.com/lyova24/keepy/actions/workflows/docs.yml/badge.svg)](https://github.com/lyova24/keepy/actions/workflows/docs.yml)
[![Dependency security](https://github.com/lyova24/keepy/actions/workflows/security.yml/badge.svg)](https://github.com/lyova24/keepy/actions/workflows/security.yml)

A native macOS application for local, encrypted credential collections.
Formerly bunch-of-keys; existing vaults migrate automatically to Keepy.
Requires **macOS 14 Sonoma or later**. [Latest release](https://github.com/lyova24/keepy/releases/latest).

The interface uses SwiftUI and AppKit: a standard Mac window, a compact tree with
keyboard navigation and drag-and-drop, native menus, file panels, and Settings.
Optional **Liquid Glass** adds native glass surfaces and a translucent background
across the entire window on macOS 26 and later.
System, Light, and Dark appearance remain available on every supported Mac.

There is no cloud sync, telemetry, account requirement, or password recovery.
The macOS app includes `keepy-cli`. [Build the CLI](docs/CLI.md) from source on Linux and Windows.

## Features

- Multiple independent vaults with separate master passwords.
- Optional per-vault Touch ID unlock on supported Macs with a provisioned,
  signed build; master-password unlock remains available in every build.
- Recursive groups and entries; direct tree and field drag-and-drop; search
  through names, labels, and visible values without searching masked secrets.
- macOS-style colored tags on groups and entries, with multiple tags per item
  and color filters that combine with search while retaining the tree context.
- Editable Text, Secret, URL, and structured SSH fields, stable field IDs,
  explicit masking and reveal, click-to-copy, and HTTP(S) browser actions.
- Reusable named OpenSSH keys stored inside encrypted vaults, guarded deletion,
  encrypted-key passphrase prompts, and Terminal connections through a private,
  short-lived in-memory agent. Private keys never become temporary key files.
- YAML import through the native file picker.
- Inactivity and configurable screen locking, conditional clipboard clearing,
  launch at login through ServiceManagement, and menu bar operation.
- One Settings window for app preferences and unlocked-vault configuration.
- Per-vault custom names for the seven colors, stored inside the encrypted vault.
- Tags on groups, entries and individual fields; menu bar actions copy fields,
  open URLs or connect SSH from colored tag submenus using encrypted per-vault choices;
  compact credential labels with optional full folder paths.
- A configurable global menu bar shortcut (Command-F8 by default).
- Existing 1.x macOS vaults open in place, with the same encryption and storage
  locations. Back up data before upgrading; see the installation guide.

## Install and build

Download the DMG for Apple Silicon (`arm64`) or Intel (`x86_64`), verify its
checksum, then drag the app into Applications. See
[macOS installation](docs/INSTALL_MACOS.md) for unsigned builds and updates.

For a local build, use macOS 26.6+ with Rust stable and Xcode 27.0 (including its
macOS 27 SDK), or matching Command Line Tools 27, then run:

```sh
bash scripts/build-macos.sh
open target/macos/$(uname -m)/Keepy.app
```

The Swift source also has a Swift Package manifest for opening in Xcode. The
packaged application embeds the Rust service alongside the native executable.

## Documentation

**[Read the documentation online](https://lyova24.github.io/keepy/)** —
installation, illustrated user guide, SSH keys, and contributor documentation.

- [User guide](docs/USER_GUIDE.md)
- [Development and packaging](docs/DEVELOPMENT.md)
- [Architecture](docs/ARCHITECTURE.md)
- [SSH keys](docs/SSH_KEYS_V2.md)
- [Security policy](SECURITY.md)
- [Changelog](CHANGELOG.md)

See [Keepy CLI](docs/CLI.md) for terminal and agent access.
