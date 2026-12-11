# Changelog

## 2.3.35 - 2026-12-11

- Review and deny terminal agent requests before unlocking, then confirm resolved field access with a live expiry countdown (#91).

## 2.3.34 - 2026-12-11

- Add Never and convenient intervals for desktop idle locking while preserving independent computer lock and agent expiry (#89).

## 2.3.33 - 2026-12-11

- Keep existing vault sessions connected when a new client fails to initialize, and identify app-pipe and broker-socket failures in diagnostics (#88).

## 2.3.32 - 2026-12-11

- Make agent review easier to scan, defer requests during edits, and simplify the agent action and icon in the toolbar (#90).

## 2.3.31 - 2026-12-11

- Keep the vault unlocked when reselected and use a single vault selector on the lock screen (#92).

## 2.3.30 - 2026-12-11

- Fix blank Keepy windows on macOS 26 with Liquid Glass enabled, including the vault unlock screen.

## 2.3.29 - 2026-12-11

- Add `keepy-cli run` to supply explicitly mapped vault fields as environment variables to a command, with masked password input or an existing scoped grant (#53).
- Recheck authorization and vault revision immediately before launch and preserve the child's arguments, streams and exit status.

## 2.3.28 - 2026-12-11

- Support headless Linux over SSH, including CLI approval, nested SSH prompts, and safe clipboard and browser fallbacks (#82).
- End terminal approval sessions on SSH disconnect and isolate ephemeral SSH agents in per-session directories on multi-user Linux hosts.

## 2.3.27 - 2026-12-10

- Pass the private agent pipe in the form Windows OpenSSH accepts, and preserve spaces in the public identity file path (#84).

## 2.3.26 - 2026-12-10

- Verify clipboard cleanup and rejection of queued copies after locking or switching vaults, and verify explicit manual copying when the macOS pasteboard helper is unavailable (#72).

## 2.3.25 - 2026-12-10

- Bundle `keepy-cli` in both macOS builds. Use it interactively or over a versioned agent protocol to browse and manage vaults, with independent GUI and terminal sessions.
- Approve limited agent access from Keepy or a terminal, issue reusable scoped grants, and explicitly authorize access to credentials and SSH keys.
- Keep the shared vault service alive when an agent runner terminates its CLI process group, and offer Restart Keepy from the vault service error screen.
- Record service errors, unexpected exits, and stalls in a size-limited local diagnostic journal without storing vault contents or request arguments.
- Make immediate vault locking on computer lock configurable. Display sleep alone no longer locks the vault ahead of the inactivity timer (#85).
- Keep the Liquid Glass backdrop inside the supported window hierarchy to avoid AppKit warnings.
- Update SSH signing, JSON, and URL dependencies to address RustSec advisories.

## 2.3.24 - 2026-12-10

- Keep the shared service running when an agent runner terminates its CLI process group.
- Add Restart Keepy to the vault service error screen.
- Keep command errors from triggering the vault service error screen.

## 2.3.23 - 2026-11-02

- Read approved SSH connection parameters and referenced private keys explicitly through the shared core (#81).

## 2.3.22 - 2026-11-02

- Add reusable scoped agent grants with private capability files, retained broker sessions and explicit revocation (#87).

## 2.3.21 - 2026-11-02

- Approve scoped agent requests in a human CLI without a GUI, including metadata-only discovery (#86).

## 2.3.20 - 2026-10-23

- Add Linux and Windows CLI runtimes, native clipboard ownership, default browsers and SSH in the current terminal (#84).

## 2.3.19 - 2026-10-23

- Make terminal unlock immediate and field actions match GUI, with visible actions and manual-copy fallback (#83).

## 2.3.18 - 2026-10-23

- Reject stale GUI and snapshot-based CLI saves without overwriting concurrent commits (#80).

## 2.3.17 - 2026-10-23

- Add native user-approved scoped agent access without sharing master passwords (#77).

## 2.3.16 - 2026-10-23

- Add partial security preferences, encrypted tray filters and activity-aware session expiry (#76).

## 2.3.15 - 2026-10-23

- Add vault renaming and atomic master-password changes with session invalidation (#75).

## 2.3.14 - 2026-10-23

- Add protected atomic YAML import with bounded append receipts (#74).

## 2.3.13 - 2026-10-23

- Add explicit validated URL opening with protected native dispatch and redacted feedback (#73).

## 2.3.12 - 2026-10-23

- Add explicit credential copy with native clipboard ownership and bounded cleanup (#72).

## 2.3.11 - 2026-10-23

- Add explicit terminal and agent SSH connections using short-lived one-key agents (#71).

## 2.3.10 - 2026-10-19

- Add protected CLI SSH key management and file import, stable replacement references and guarded deletion; bound encrypted vault writes (#70).

## 2.3.9 - 2026-10-19

- Add CLI item and field tags, encrypted custom color names and inherited tag filters combined with search (#69).

## 2.3.8 - 2026-10-19

- Add live terminal search with GUI matching semantics, protected metadata results and restored tree expansion (#68).

## 2.3.7 - 2026-10-19

- Add scoped atomic credential reads, private-stdin one-shot raw output and expiring explicit terminal reveals (#67).

## 2.3.6 - 2026-10-19

- Add transactional UUID-anchored moves and field ordering with terminal destination and position previews (#66).

## 2.3.5 - 2026-10-19

- Add atomic per-field patches and protected Text, Secret, URL and SSH editors with multiline paste and stable identities (#65).

## 2.3.4 - 2026-10-19

- Add CLI entry creation, atomic editing with preserved omitted credentials and confirmed deletion (#64).

## 2.3.3 - 2026-10-19

- Add atomic CLI folder creation, renaming and confirmed recursive deletion with keyboard destination selection (#63).

## 2.3.2 - 2026-10-19

- Add keyboard tree browsing and bounded metadata queries with stable vault, node and field references (#62).

## 2.3.1 - 2026-10-19

- Add independent CLI vault creation, selection, password unlock and locking through masked terminal forms and agent commands (#61).

## 2.3.0 - 2026-10-19

- Add the shared Rust broker with independent GUI/CLI authentication, a terminal shell, versioned agent sessions and packaged keepy-cli (#60).

## 2.2.10 - 2026-10-17

- Use compact entry/field labels in menu bar credential groups by default; add
  an immediate, persistent Show full credential names setting and retain full
  paths in tooltips (#59).
- Consolidate tag names, tray tags, SSH keys, Touch ID, vault details and master
  password changes into the Settings window under Current Vault. Hide vault
  settings while locked and replace scattered configuration dialogs with a
  single settings entry point.
- Protect unsaved drafts when switching settings pages, selecting SSH keys,
  closing Settings or quitting; clear vault drafts on lock or vault switch.

## 2.2.9 - 2026-10-17

- Add encrypted per-vault custom names for the seven existing tag colors (#51).
- Provide a Tag Names editor with Save, Cancel, per-color Reset, trimming,
  a 40-character limit and case-insensitive validation against all effective names.
- Group tray credentials in collapsed native submenus per enabled tag, with
  colored markers, custom names and coherent empty states.
- Show custom names with their colors throughout pickers, context menus,
  filters, tray settings, tooltips and accessibility; preserve stable identities,
  tag assignments and active filters across rename/reset and failed saves.

## 2.2.8 - 2026-10-17

- Adopt macOS SDK 27 with matching Xcode/Command Line Tools 27, a shared
  toolchain selector, early Swift/Clang/linker probes and isolated module caches (#56).
- Pin CI, manual builds and releases to Xcode 27.0 on the xcode-27 runner;
  consistently use the selected tools for Rust, Swift, native tests and update helpers.
- Keep SwiftUI state on the existing property wrapper explicitly, avoiding
  SDK 27's new macro/plugin dependency in Command Line Tools builds.
- Verify SDK and macOS 14 deployment metadata in both arm64 and x86_64 bundles;
  preserve runtime availability guards, identity, signing and encrypted formats.

## 2.2.7 - 2026-10-16

- Add encrypted colored tags on individual credential fields, editable in the
  entry form and field context menu, with field tag indicators and filtering (#58).
- List matching fields in the tray with entry names and group paths; inherit
  entry/group tags and deduplicate matches.
- Perform the same copy, URL or SSH action as Return in the main tree, without
  opening the workspace for successful background actions. Preserve clipboard
  clearing, SSH passphrase prompts, editor guards and stale-action protection.

## 2.2.6 - 2026-10-16

- Add per-vault Show in tray preferences for each colored tag, disabled by
  default and stored in the encrypted payload (#13).
- Show matching credentials once in the menu bar, including descendants of
  tagged groups; selecting one reveals it in the main tree.
- Update the list as tags change, protect unsaved editors, and remove credential
  names immediately when locking. Add coherent empty and unconfigured states.

## 2.2.5 - 2026-10-16

- Treat search and tag-filter expansion as temporary and restore the original
  group and entry expansion after clearing filters (#42).
- Recompute expansion when the query changes even if results stay identical;
  keep tag-filter ancestors visible without retaining search-opened entries.

## 2.2.4 - 2026-10-16

- Add vault renaming and password changes from the Vault menu, with shared name
  validation, current-password verification and password confirmation (#49).
- Preserve vault identity, contents and file paths; atomically replace password
  wrapping with a fresh salt and nonce, then lock and invalidate Touch ID.
- Protect open editors and stale requests; explain that existing backups keep
  their original passwords.

## 2.2.3 - 2026-10-16

- Open the native menu bar menu globally with Command-F8, including while
  Keepy is hidden or its main window is closed (#57).
- Add immediate shortcut recording, disabling and reset in Settings; preserve
  the previous shortcut on registration conflicts and release it on shutdown.

## 2.2.2 - 2026-10-16

- Add optional per-vault Touch ID enrollment and unlocking through the macOS
  Data Protection Keychain, with current-biometry access controls and continued
  master-password access (#55).
- Bind enrollment to the vault and its password wrapping; cancel pending unlocks
  on lock, switch, and shutdown, and reject expired or reused unlock requests.
- Support provisioning profiles for signed builds; explain Touch ID unavailability
  in ad-hoc builds without weakening Keychain protection. Document signing,
  fallback, and hardware verification requirements.
- Explain Touch ID unavailability in English tooltips on menu items and the
  information indicator in the Touch ID dialog.

## 2.2.1 - 2026-10-15

- Enable arrow-key navigation immediately after opening or unlocking a vault,
  while leaving the tree unselected until the first navigation action (#46).
- Retry initial focus when the outline actually joins its window; preserve
  search, editor and dialog focus and handle empty trees without selecting rows.

## 2.2.0 - 2026-10-15

- Add authenticated in-app updates with Sparkle, manual menu checks, automatic
  check preferences, release notes, download progress and recoverable errors (#43).
- Protect open editors and unsaved Settings before quitting or updating, and
  lock the vault and stop the service before restart.
- Publish signed architecture-specific update archives and feeds alongside
  recovery DMGs; require Ed25519 authentication even for ad-hoc builds.

## 2.1.1 - 2026-10-14

- Add a reproducible Diplodoc documentation site with navigation, local search,
  pull request checks, and GitHub Pages publishing (#44).
- Illustrate the user and SSH guides with native application screenshots using
  synthetic data, including theme settings; document isolated demo preparation.
- Preserve the Markdown sources and reuse the root security policy, changelog,
  and logo assets during the site build.
- Complete the Keepy rename across application identity, executables, native
  sources, runtime paths and documentation (#9).
- Move existing Application Support data and backups to Keepy automatically,
  preserving encrypted vaults and settings with guarded migration.
- Migrate system preferences and caches to the new bundle identity and show
  the actual installed version in Settings. Re-register an enabled login item
  under the Keepy identity and explain startup migration failures.

## 2.1.0 - 2026-10-14

- Renamed the application to Keepy with a thin green/blue wordmark and a
  matching vector keyring on a shared ring, reused in the application icon, menu bar, authentication
  and empty workspace. Generate all icon sizes from the same native path (#9).
- Preserve existing vaults, encryption, storage locations and application
  identity during the rename. Native bundles and DMGs now use the Keepy name.

## 2.0.1 - 2026-10-13

- Added macOS-style colored tags for groups and entries, with visible tag
  indicators, tag editing, and filtering combined with text search (#41).
- Keep ancestor groups visible around matches and show descendants of a tagged
  group; tags stay encrypted, survive edits and moves, and older vaults open
  with no tags. Clear temporary filters when locking or switching vaults.
- Added keyboard access to tag filtering: Shift-Tab opens the popover, arrow
  keys navigate colors, Return toggles tags, and Escape restores the opener's
  focus.
- Aligned tag markers to a consistent right margin across nesting depths,
  window resizing, and scrollbar changes.

## 2.0.0 - 2026-10-09

- Replaced Tauri and the web interface with a native SwiftUI/AppKit macOS
  application, standard window controls, and one compact tree for groups,
  entries, fields and inline editors. Added native menus, settings, file panels,
  a single toolbar creation menu, and direct tree and field drag-and-drop.
- Added optional native Liquid Glass on macOS 26 and later, with system,
  light, and dark appearance and accessibility-aware rendering.
- Applied the Liquid Glass preference to the entire main and Settings windows,
  including their title bars, with native behind-window blur and an opaque
  fallback when disabled or Reduce Transparency is enabled.
- Preserved encrypted vault compatibility, multiple vaults, structured fields,
  YAML import, reusable SSH keys, and the in-memory SSH agent.
- Added native clipboard ownership checks, sleep/session locking, and login
  items through ServiceManagement. Removed Linux and Windows support and
  replaced packaging and CI with macOS-only builds. Requires macOS 14+.

## 1.7.1 - 2026-09-29

- Fixed ephemeral SSH agent startup with long macOS temporary paths by using
  a short private session directory when the Unix socket path would be too long.
- Added regression coverage for long runtime paths, socket permissions, and cleanup.

## 1.7.0 - 2026-09-29

- Added macOS support with native application and DMG bundles, browser and
  Terminal integration, macOS runtime storage for ephemeral SSH agents, and a
  manual Intel and Apple Silicon package workflow.
- Kept Linux-only D-Bus monitoring and dependencies isolated from macOS builds
  while preserving the existing Debian package.
- Documented macOS installation for both architectures, checksum verification,
  the unsigned-build warning, scoped Gatekeeper overrides, updates, data
  retention, and uninstall behavior.

## 1.6.1 - 2026-09-24

- Indented entry containers alongside nested groups and applied the same
  container offset to credentials so parent-child relationships are clear.

## 1.6.0 - 2026-09-24

- Enabled immediate vault-tree keyboard navigation without an initial click
  and made Left Arrow move from child content to its containing group or entry
  before a repeated press collapses it; the active row now uses a compact blue
  indicator on its left edge instead of a surrounding focus frame.

## 1.5.2 - 2026-09-24

- Disabled text selection throughout the non-editable application interface
  while preserving normal selection inside text inputs and text areas.

## 1.5.1 - 2026-09-21

- Added change-aware CI that skips native builds for documentation-only
  updates, caches Cargo artifacts, and runs locked Rust and UI checks.
- Added weekly and dependency-change security checks with RustSec auditing,
  license and source policy enforcement, and grouped Dependabot updates.
- Added synchronized version validation and a manual Debian artifact build
  without automatic releases, tags, or package signing.

## 1.5.0 - 2026-09-21

- Added click-to-toggle group headers and accessible keyboard navigation across
  visible groups, entries, and expanded fields, including copy, browser, and
  SSH field activation.

## 1.4.0 - 2026-09-21

- Added secure SSH connection launching in the system terminal through a
  per-connection, owner-only, in-memory SSH agent with direct argument passing,
  encrypted-key passphrase prompts, bounded lifetime, lock/exit cleanup, and
  persistent failure output so connection errors remain visible; connection
  controls now return to their ready state when the terminal closes, and the
  selected agent key is used consistently across hosts regardless of SSH
  configuration-specific `IdentityFile` rules.

## 1.3.0 - 2026-09-21

- Added structured SSH connection fields and reusable named OpenSSH private
  keys with encrypted vault storage, safe metadata-only frontend views,
  reference-preserving rename and replacement, guarded deletion, validation,
  and backward-compatible schema migration.

## 1.2.1 - 2026-09-21

- Removed the large standalone logo from the unlock screen and tightened the
  heading spacing while preserving the window-header branding.

## 1.2.0 - 2026-09-20

- Added System, Light, and Dark appearance modes, persisted the selected mode,
  followed live operating-system appearance changes in System mode, and kept
  existing explicit Light and Dark preferences compatible.

## 1.1.7 - 2026-09-20

- Reflowed group and entry editors at compact window sizes so names, fields,
  status badges, drag controls, and actions remain readable without overflow,
  allowed unsaved drafts to be dragged directly into their target group, and
  made the last opened or clicked group the default destination for new drafts
  until the user clicks outside that group and its entries.

## 1.1.6 - 2026-09-20

- Replaced oversized group and entry drag snapshots with header-only previews
  that preserve the row width at 105% of its original size across display
  scaling levels and retain translucent drag feedback.

## 1.1.5 - 2026-09-20

- Removed the duplicate Note field type while transparently loading legacy
  Note fields as Text without changing their labels or values.

## 1.1.4 - 2026-09-20

- Kept the in-app minimize and close controls visible at compact window sizes
  and tightened the header without sacrificing accessible actions.
- Centered a compact, capped-width search field between the vault identity and
  the right-side action groups on wide headers.

## 1.1.3 - 2026-09-20

- Made the configured minimum window dimensions the default size for the vault
  workspace while preserving content-based setup and unlock sizing.

## 1.1.2 - 2026-09-20

- Replaced the square native window shadow with a visible, soft CSS shadow that
  follows the rounded app surface on light and dark backgrounds and aligned
  resizing with the visible window edge.

## 1.1.1 - 2026-09-20

- Hid the search placeholder while the field is focused and restored it when
  the empty field loses focus.

## 1.1.0 - 2026-09-17

- Made each displayed field value an accessible copy target and removed the
  separate copy button.
- Added brief inline and toast feedback after copying while keeping reveal and
  edit controls independent.

## 1.0.0 - 2026-09-16

- Replaced the sidebar and group/entry creation dialogs with one compact
  workspace for inline creation, editing, and inspection.
- Added root-level and nested drafts, full read-only entry paths, compact
  collapsed entry rows, and direct drag-and-drop for moving or reordering
  groups and entries with cyclic nesting prevention.
- Matched the workspace across light, dark, desktop, and narrow layouts with
  dense hierarchy lines, compact fields, and consistent icon controls.

## 0.5.0 - 2026-09-16

- Added field-order controls to the entry editor and persisted the selected
  order without changing field identifiers, values, types, or masking.

## 0.4.0 - 2026-09-16

- Collapsed entries by default and added per-entry controls that reveal or
  hide their fields at every group nesting level.

## 0.3.0 - 2026-09-16

- Collapsed all sidebar groups by default and added accessible controls for
  expanding and collapsing nested groups.

## 0.2.1 - 2026-09-16

- Made window dragging reliable by using Tauri's native drag region while
  keeping title-bar controls interactive.

## 0.2.0 - 2026-09-16

- Replaced the GNOME window frame with a compact in-app title bar.
- Made setup and unlock forms the window surface instead of nesting them in a
  second card.
- Added rounded, transparent window edges and a restrained window shadow.
- Added in-app minimize, hide-to-tray, explicit window dragging, and
  edge/corner resize controls.
- Added content-measured startup sizing for setup/unlock and a larger vault
  workspace.
- Reduced the minimum master-password length from 12 to 8 characters.

## 0.1.0 - 2026-09-16

- Initial Linux release with encrypted vaults, a hierarchical credential tree,
  YAML import, tray integration, autostart, auto-lock, and Debian packaging.
