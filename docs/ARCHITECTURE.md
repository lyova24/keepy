# Architecture

The Keepy desktop app uses SwiftUI/AppKit and targets macOS 14 and later.
`keepy-cli` runs on macOS, Linux, and Windows using the same Rust core.

## Components

```text
SwiftUI application + AppKit outline + native system integrations
                    │ private inherited stdin/stdout pipes
keepy-core pipe proxy ───── keepy-cli terminal / agent
                    │ owner-authenticated Unix socket
Shared Rust broker: src/protocol.rs → per-client src/app.rs
                    │ transactional operations
src/core: model, validation, YAML import, Argon2id/XChaCha20-Poly1305
                    │ atomic writes
config.json + vaults/<uuid>.bok
```

The Keepy app bundle contains `Contents/MacOS/keepy` (Swift), `keepy-core`
(the GUI pipe proxy) and `keepy-cli` (terminal and agent client). Both connect
to one automatically started Rust broker per data directory. Every connection
has an independent password-verified vault session, idle timer and SSH lifecycle.
GUI unlocking never authorizes CLI access. JSON requests are newline framed with
request IDs and bounded to 72 MiB in the core transport (8 MiB in the public CLI
protocol). Secret arguments travel over private pipes and the owner-only local
socket on macOS and Linux, or the owner-restricted named pipe on Windows.
The broker verifies the connecting user and serializes refresh, command execution,
and atomic persistence. It exits after three seconds without active clients or
retained grants.
EOF locks only that client's session. No network listener is exposed. See
[CLI](CLI.md) for endpoint permissions, startup races and request limits.

An exclusive file lock prevents simultaneous service writers for the same data
directory; macOS app launches activate an existing instance. CoreClient handles
transport; AppStore publishes the masked view, selection, editor state, settings,
and active connections. A generation counter rejects late responses after
locking. SwiftUI uses one native outline for groups, entries, fields and inline
editors, forms, commands, Settings and an AppKit NSStatusItem menu. AppKit's NSOutlineView supplies native
hierarchical keyboard navigation, selection, context menus, and direct moves.
Search and tag filters disable ordering operations because filtered indices are
ambiguous.
Field editors use direct drag-and-drop and preserve stable field identities.

Groups and entries carry a validated set of seven color tags in the encrypted
payload and masked view. Tags default to empty when decoding older vaults.
The native tree combines an OR across selected colors with text search; tag
matches on a group include descendants, and ancestors of matching items remain
visible. Filters are temporary session state and clear on lock or vault change.

Each client can unlock one vault at a time. Clients may unlock different vaults. Model changes clone the current data,
validate, encrypt, atomically persist, and then commit the in-memory update.
Names, fields, tags, and SSH key documents remain encrypted. Ordinary view
responses contain no masked values or private key documents. Explicit reveal,
edit and copy actions request field values separately. The native pasteboard clears only
while its change counter still matches the app's write. Locking clears pending
clipboard data owned by the app as well as reveals, drafts, and active agents.

Optional Touch ID uses the native Data Protection Keychain. Explicit enrollment
re-verifies the current vault's on-disk password wrapping and sends a dedicated
credential over the inherited pipe, outside ordinary view/bootstrap payloads.
The Keychain stores the 32-byte password-derived wrapping key in a versioned,
vault-bound credential under a current-biometry ACL; it never stores the password.
Unlock uses a one-use, 60-second backend ticket. Locking invalidates the ticket
and the native LAContext; UI generation checks reject late results. Biometric credentials stay within
the originating client connection; other clients still require their own authentication. See [Touch ID](TOUCH_ID.md) for the complete design,
signing constraints, and hardware verification procedure.

A backend watchdog enforces inactivity independently of the native UI's polling.
Local AppKit input updates activity. The desktop connection can skip its idle lock
when the user selects **Never**. Agent consent, CLI sessions and retained grants
continue to observe the configured inactivity interval and their access limits.
The UI observes the distributed macOS
screen-lock notification and locks the vault when the persisted
`lock_on_computer_lock` preference is enabled. The preference defaults to enabled
when absent in an existing registry. Display sleep leaves inactivity enforcement
to the backend.
The app remains available in the menu bar after closing the main window. Quit
first requests a lock, then closes the pipe and waits for graceful service exit.

Settings live in the existing registry, including appearance and Liquid Glass.
The global tray shortcut is a local UserDefaults preference, applied immediately
through an exclusive Carbon hotkey registration without Accessibility monitoring.
ServiceManagement's SMAppService controls launch at login. On macOS 26+, the
Liquid Glass preference combines SwiftUI glassEffect surfaces with a native
NSVisualEffectView using behind-window blending across the main and Settings
windows. The window and title-bar backgrounds are transparent; the native
material stays below the SwiftUI content and resizes with the window. Disabling
the preference or enabling Reduce Transparency restores an opaque background.
Standard Mac controls follow the operating system's appearance.

## Compatibility and storage

The envelope and encrypted payload formats are unchanged. Existing macOS 1.x
registry and vault files are discovered in:

```text
~/Library/Application Support/Keepy/config.json
~/Library/Application Support/Keepy/vaults/<uuid>.bok
```

New preference keys deserialize with defaults when opening older registries.
Legacy Note fields continue to decode as Text, and schema v1 data keeps its
existing field identities during the existing v2 SSH-schema migration.
Application directories have mode 0700 and vault files mode 0600. Atomic writes
use an exclusive temporary file, sync, rename, and directory sync.

For development and automated tests only, KEEPY_DATA_DIR redirects both
registry and vault storage. Testing uses synthetic vaults in temporary folders.
SSH agents use private per-connection temporary directories, with a short /tmp
fallback for Darwin's Unix socket path limit. See SSH_KEYS_V2.md for details.

## Branding

`AppLogo.swift` defines the Keepy keyring as a vector composition. The
menu-bar template and SwiftUI branding reuse that composition. The geometric
wordmark outlines and green/blue palette are defined in the same file.
`render-logo.swift` exports `icons/logo.svg`, `icons/wordmark.svg` and the
1024-pixel `icons/icon.png`; packaging renders the same source before generating
all ICNS representations. Stock folder,
entry, field and action symbols retain their functional meaning.

The app, bundle identity, native target, service executable and runtime paths
use Keepy. On macOS, discovery moves earlier Application Support data and backup
folders with a same-parent atomic rename under a migration lock and the prior
service's instance lock. Linux uses the same migration for legacy folders under
its local data directory. Conflicting destinations and invalid/missing
registered vault files stop migration before any rename. Interrupted moves
resume on launch. On Windows, discovery opens or creates the `Keepy` data
directory and leaves legacy-named directories and backups in place.
System preferences, cache and saved-state paths move to the new bundle identity;
if a new path already exists, the earlier copy is retained in Keepy backups.
The immutable original authenticated format domain remains unchanged so existing
encrypted vaults keep opening with their existing passwords.

Vault management targets the unlocked vault UUID explicitly. Renaming commits
only the registry before changing session metadata. Password changes verify the
current password, prepare fresh Argon2id salt and XChaCha20-Poly1305 wrapping
nonce for the same vault key, and preserve the encrypted payload. The atomic
vault write precedes locking and SSH cleanup. Old biometric bindings no longer
match; native password forms clear when dismissed or the session changes.

Per-vault `tray_tags` is an optional array in the encrypted payload (empty for
older vaults); public vault summaries and the plaintext registry do not contain
it. Fields also have optional encrypted `tags`; legacy fields default to empty.
Field update inputs may omit tags to preserve them by field UUID, while an
explicit empty list clears them. Dedicated tag mutations never fetch secrets.
The native menu derives deduplicated field targets from direct tags and inherited
entry/group tags, retaining only vault/entry/field IDs and display metadata.
Only changed menu snapshots are rendered, preserving keyboard navigation during
background refresh. Locking cancels tracking and removes credential menu items.
Tray targets are revalidated against the current vault and tag eligibility before
using the same action dispatcher as Return in the outline. Clipboard, URL and
SSH responses check the session generation before publishing effects. Successful
background actions do not navigate or open the workspace; errors and encrypted
SSH passphrase requests use the existing window UI.

Optional `tag_names` maps the seven existing color identities to custom names
inside the encrypted payload. Empty/own-default names normalize to no override;
names are trimmed, limited to 40 Unicode scalars, and compared in lowercase
against every effective name (including defaults). The vault-bound mutation
validates a clone before encrypting and atomically writing it. A failed write
never commits names or changes node/field tags. Public registry summaries do not
contain tag names. Swift resolves labels through the current vault and reloads
outline presentation on metadata changes without changing filters or expansion.

The tray projects matching fields into one native submenu per enabled color,
ordered by the stable color list. Each group has a colored marker and current
custom label; credentials are deduplicated within each group. Fields matching
several tags are available in every matching group. Menu snapshots include group
labels so renaming refreshes existing menus, while entry actions still revalidate
the current vault and eligible field IDs before dispatch.


Settings uses a single native window with General and unlocked-only Current
Vault navigation. Configuration editors are embedded pages rather than sheets;
the main window retains sheets only for creating a vault and interactive SSH
passphrases. Draft guards block page changes and closing without an explicit
discard, track pending edits for update/quit policy, and cancel/erase vault-local
state when the session changes. SSH-key settings can be opened while preserving
an entry draft; other vault pages require the entry to be finished first.

The native tray preference `trayShowFullCredentialNames` lives beside the global
shortcut in local UserDefaults (isolated for synthetic runs). Missing values
select compact entry/field labels, capped at 60 characters. Full labels include
the path and are capped at 100 characters; tooltips always retain full context.
The menu observes changes independently of vault updates and preserves field
identities and action dispatch in either mode.

## Shared terminal service

The GUI's inherited-pipe `keepy-core` process now proxies to an owner-authenticated
local Unix broker also used by `keepy-cli`. The broker owns the existing writer
lock and gives every connection its own AppState, password-verified vault session,
idle timer and SSH lifecycle. A request gate serializes refresh and atomic commit;
refresh decrypts the latest payload with that session's vault key, and a changed
password wrapping invalidates its authorization. No password is retained for
refresh. GUI polling sees committed CLI edits through its ordinary bootstrap.
See [CLI](CLI.md) for the endpoint/lifetime/security contract.
