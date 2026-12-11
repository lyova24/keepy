# Keepy CLI

`keepy-cli` shares the native application's Rust model, encryption, migrations,
application service and atomic storage. It uses the same vault files. Supports
macOS 14+ (Apple Silicon/Intel), Linux and Windows; no cloud account is needed.

On Linux/Windows build with `cargo build --release --bin keepy-cli` and place the
resulting executable in a directory on PATH. The CLI can spawn its own broker
and clipboard helper; no native GUI or separate core executable is required.
On Windows, the CLI uses `%LOCALAPPDATA%\Keepy` by default and leaves any
legacy-named data and backup directories in place.
On macOS build using `bash scripts/build-macos.sh`. The signed executable is included at
`Keepy.app/Contents/MacOS/keepy-cli`. Add that directory to PATH, or create a
symlink in your own bin directory. For development use `cargo run --bin keepy-cli`.
`keepy-cli --help`, `--version` and `capabilities` do not open storage.

## Use Keepy on a headless Linux host

Install `keepy-cli` on the remote Linux host. Run `ssh -t user@host keepy-cli`
for the keyboard interface. Press Enter to unlock after entering the masked
password. Opening a stored SSH connection runs OpenSSH in that same terminal,
where you can check the host key and answer its prompts.

An agent can use `ssh -T user@host keepy-cli session` with private stdin/stdout.
Approve its scoped request in a separate terminal with
`ssh -t user@host keepy-cli approve`. Both connections use the remote host's
existing vault and per-user broker. Keep the approval terminal open for the
duration of a live request, or issue a [reusable grant](#pre-issued-reusable-agent-access) with an
explicit expiry. Send credentials and private keys only through protected input
and output channels.

Without an X11 or Wayland display, Copy offers **Reveal for manual copying**.
Opening a URL explains that a graphical browser is unavailable. Use `v` on the
URL field to reveal it explicitly. An agent sees redacted errors for these
actions and can use `field_value` if its session is authorized for the field.

## Ownership and authentication

GUI and CLI work simultaneously as independent clients of a shared Rust broker.
Human CLI sessions authenticate with their own password. Agents can instead
request explicit native consent through the flow below; unlocking the GUI alone
grants nothing. Password-authenticated clients lock independently. Delegated
agent grants also end when their approving human session locks or disconnects. The broker
alone holds the data-directory writer lock, serializes refresh/validation/save,
and refreshes each authenticated client's data before its next operation. Password
changes invalidate prior sessions on their next service check, including the
background monitor.

The broker starts automatically. Windows uses per-user named pipes with explicit
SID ACLs and peer-process ownership checks; Unix uses an owner-only socket inside a private
0700 directory under `/tmp/keepy-broker-<uid>`, and checks peer UIDs in both
directions. No network listener is opened. Socket names identify the canonical
data directory, so different synthetic directories remain isolated. At most 64
connections are accepted; messages are bounded and pipe requests have timeouts.
When all clients disconnect, it exits after three seconds, clearing remaining
state. OS file locking resolves simultaneous startup and releases ownership after
a crash; a new owner removes a stale socket only after acquiring that lock.
An older Keepy binary that holds the old exclusive lock must be quit once before
using the updated clients. `KEEPY_DATA_DIR` redirects both clients for tests.

Authorization belongs to this client connection and its private pipes. An unlocked GUI
confers no authorization. Agents should spawn `keepy-cli session` with private
stdin/stdout pipes, not a shell pipeline containing passwords. Never put secrets
in arguments, command history, environment variables, logs or temporary files.
The parent agent controls its own pipes and can see values explicitly delivered
to it; this does not protect against malicious software running as the same user.
EOF/exit locks the vault and clears session-owned sensitive buffers where possible.
Terminal mode restores raw mode, cursor and alternate screen on normal exit,
Ctrl-C, SIGINT, SIGHUP and SIGTERM. SIGKILL cannot run cleanup; `reset` recovers a
terminal killed this way.

## Agent protocol (version 1)

`keepy-cli session` accepts UTF-8 newline-framed JSON requests, up to **8 MiB**
per request. One request produces one response. It reads requests sequentially;
there is no unsolicited output. stdout contains only JSON results; stderr carries
diagnostics. Keep stdin open to retain the explicitly authenticated session.

```json
{"version":1,"id":1,"command":"capabilities","params":{}}
{"version":1,"id":2,"command":"status","params":{}}
```

Success: `{"version":1,"id":2,"ok":true,"result":{...}}`.
Failure: `{"version":1,"id":2,"ok":false,"error":{"code":"locked","message":"..."}}`.
Malformed requests use ID 0 and never echo the input. Unsupported protocol
versions are rejected. Oversized input closes the process. No screen scraping,
prompts or ANSI output occurs in machine mode.

`keepy-cli COMMAND` reads one JSON object of parameters from stdin, executes a
single command, writes one response and exits (locking any session). Use persistent
mode for authentication followed by data operations. `capabilities` lists supported
commands. Data commands will require explicit vault UUID and session authorization;
neither names nor a previous GUI unlock imply access.

Exit codes: 0 success; 2 usage/validation; 3 authentication/locked/session;
4 incompatible service owns storage; 5 storage or input/output error. In persistent
mode individual errors are returned and processing continues; process exit reflects
the last completed request. EOF without requests succeeds. A broken response pipe
ends the session. Consumers must check each response's `ok` value.

## Run a command with vault fields

Use the same installed `keepy-cli` to supply environment variables to a single
command. Create `keepy.json` in your project. Use `vault_list` for the vault UUID
and an authenticated `tree` or `get` request for the entry and field IDs. Rename
and move operations preserve these IDs.

```json
{
  "vault_id": "972901c0-f6d2-48c6-a124-08c1076fb565",
  "env": [
    {
      "name": "APP_TOKEN",
      "entry_id": "e354ecc4-45f1-4264-8dd3-604f6e5f1934",
      "field_id": "08b76571-87ab-44a7-90cf-0a7d8ee0434c"
    }
  ]
}
```

```sh
keepy-cli run --config keepy.json -- ./my-service --dev
keepy-cli run --help
```

A run uses one vault and accepts 1–128 mappings in a JSON file up to 64 KiB.
Names use letters, digits and underscores, beginning with a letter or
underscore. Names must be unique, ignoring case on Windows. The mapped fields
can be Text, Secret or URL. Keepy rejects SSH fields, values containing NUL, and
missing entries or fields before starting the command. Keep passwords and
credential values out of the config so the file contains only references.

With a terminal on stdin and stderr, Keepy prompts for the master password
with input hidden. Escape or Ctrl-C cancels the prompt. An interrupt during
authorization also prevents launch. A GUI unlock keeps its own session.
For a non-interactive run, use a private [reusable grant](#pre-issued-reusable-agent-access)
issued for this vault with read access to every mapped field. For example,
`grant_file` below is the original private file path returned when issuing the
grant.

```sh
keepy-cli run --config keepy.json --grant-file "$grant_file" -- ./my-service --dev
```

The CLI starts or connects to the same owner-only local broker as the GUI or
other CLI sessions. The broker resolves the complete mapping under one vault
session, and the CLI checks that the authorization and vault revision still
match immediately before launch. A locked or changed vault, expired or revoked
grant, wrong vault, or incomplete mapping prevents launch.
If the service cannot start, verify data-directory permissions and quit any
older Keepy version before retrying.

The executable receives its literal arguments, normal stdio and inherited
environment with mapped names overriding inherited values. A `PATH` mapping
requires an absolute executable path. On Windows, use an executable name
or `.exe` path. On macOS and Linux, the target takes over the CLI process and
receives signals and terminal I/O directly. On Windows, the CLI returns the
native child's exit code. Keepy reports configuration errors with code 2,
authorization errors with code 3, service errors with code 5, and a cancelled
prompt with code 130. Launch failure returns 127 if the executable is missing
or 126 if the OS cannot execute it. Keepy's own errors go to stderr.

Keepy delivers mapped secrets only in the target environment. A child can
inspect, retain or print its environment and pass it to other programs. A later
vault lock leaves already delivered values with that process and its descendants.
Run only trusted commands and keep their output secure. Environment delivery
does not protect against software already running as your user.

## Interactive terminal

Run `keepy-cli` or `keepy-cli tui` in a terminal. Up/Down selects an item;
Enter expands folders/entries and performs the selected field action: Text/Secret
copies, URL opens the browser, SSH connects. Right/Left expands/collapses;
Escape returns to the main menu; Ctrl-C exits. Space opens an actions menu and
`?` shows keyboard help. `v` explicitly reveals a value for manual copying.
A clipboard failure offers that manual option without revealing automatically.
Password Enter unlocks immediately and opens the vault; there is no Save or
JSON acknowledgment step. Enter on the last form field confirms the action. Menus scroll in small
terminals. Output sanitizes control characters from stored names. Password/secret
forms mask input; machine mode never silently enters the TUI. Native appearance,
Liquid Glass, login items, menu-bar shortcuts and Touch ID enrollment remain GUI
capabilities. Password authentication is independent of Touch ID.

## Vault lifecycle

Commands: `vault_list {}`, `vault_create {name,password,confirmation}`,
`vault_select {vault_id}` (or an unambiguous case-insensitive `name`),
`vault_unlock {vault_id,password}`, `vault_lock {}` and `status {}`.
Unlock may omit the selector after `vault_select`. Selection locks this client's
previous vault. Creation/unlock returns `{vault_id,session,unlocked:true}`.
Each unlock issues a new random session token, valid only on this connection.
Data operations require that exact `vault_id` and `session` at the top level:

```json
{"version":1,"id":3,"command":"vault_unlock","params":{"vault_id":"<UUID from vault_list>","password":"<human-only protected input>"}}
```

For agents use the native approval flow below; the master password stays in Keepy.
Human password-based integrations use a private subprocess pipe or masked Unlock
form, with no password in arguments or shell commands.
Lock, vault selection, failed unlock, timeout and EOF invalidate authorization.
An agent cannot reuse a token from another connection. `vault_list` contains only
registry names and UUIDs and does not unlock anything.

## Structure and stable references

Authenticated `tree {root_id?,max_depth?,max_items?}` returns flat preorder `items`
with stable UUIDs, `vault_id`, `parent_id`, sibling `order`, path components,
type, depth, child count and field metadata. Values and private key documents
are always omitted. `list` is the same query with depth 1 by default; `tree`
defaults to depth 64. Depth is relative to the selected root, including the root
itself at depth 0. `max_items` defaults to 1000 and cannot exceed 10000;
`truncated:true` indicates omitted results. `get {id}` returns one metadata row;
`get {path:["Folder","Entry","Field"]}` rejects ambiguous paths. UUIDs remain
authoritative when names repeat, or items are renamed/moved.

Send `vault_id` and `session` from the successful login at the top level of each
data request. In the TUI choose Browse vault; arrows navigate/expand/collapse,
Enter toggles expansion, `i` shows references, and Escape returns. The TUI's background refresh sees other clients' committed
changes without renewing inactivity.

## Folders

`group_create {name,parent_id?}` creates a folder and returns its exact UUID from
the atomic mutation. Omitted/null parent means vault root; the vault UUID can
also identify root. `group_rename {id,name}` preserves identity and contents.
`group_delete {id,confirm:true}` removes an empty folder; a nonempty folder also
requires `recursive:true` and removes its entire subtree. Validation or persistence
failure leaves previous data intact. All commands require this connection's
vault/session binding.

In Browse vault, `g` creates a folder. A destination picker starts at the selected
group, or the selected entry/field's parent group, and includes vault root.
`r` renames the selected folder; Delete/Backspace asks for confirmation and shows
the contained-item count. Save/Cancel and Escape protect unsaved form changes.

## Entries

`entry_create {name,parent_id?,fields?}` creates an entry (empty fields by default)
and returns its exact UUID. Optional initial fields use the core field contract:
`{id?,label,kind,value,masked,tags?,ssh?}`; send credentials through private pipes.
`entry_rename {id,name}` changes only the name. `entry_update {id,name?,fields?}`
updates atomically: omitting fields preserves every credential, UUID, mask, tag
and position; an explicit array replaces the field list, and `[]` clears it.
Supplied fields require explicit values; missing values are rejected, never
silently replaced with empty strings. Reuse existing field UUIDs to preserve
identity and omitted per-field tags. The returned receipt contains no values.
`entry_delete {id,confirm:true}` removes the entry and all fields.

In Browse vault, `n` creates an entry with a destination picker and name form;
`r` renames it. Delete/Backspace shows its full path, UUID and contained-field
count before confirmation. Field editing has its own dedicated controls.

## Individual fields

`field_create {entry_id,patch}` and `field_update {entry_id,id,patch}` apply a
single field edit inside the shared core transaction. Patch keys: `label`,
`kind` (`text`, `secret`, `url`, `ssh`), `value`, `masked`, `tags`, and structured
`ssh:{user,address,port?,key_id}`. A new field requires a label; Text is the
default kind and Secret defaults masked. Text/URL masks are independent.
Omitted values preserve saved data; explicit `value:""` clears it. Updates
preserve UUID, order and omitted tags. Kind changes keep values, default the mask
for the new kind and clear obsolete SSH metadata. SSH requires a saved key UUID;
ports are 1–65535 or omitted. Failed validation leaves the full entry unchanged.
`field_delete {entry_id,id,confirm:true}` removes only that field.
`field_options {}` lists kinds and key metadata without private-key documents.
Legacy Note fields decode as Text through the common core.

In Browse vault select an entry/field and press `a` to add a field, or `e` to
edit a selected field. Choose a kind with arrows and Enter. Editing asks whether
to keep, replace or clear the existing value, so metadata edits never fetch a
secret. SSH uses a key picker and separate user/host/port inputs. Left/Right or
Space changes mask choices. Ctrl-N inserts a newline in Text; Ctrl-U clears the
current input. Bracketed paste inserts literal text without activating form
shortcuts. Secret and masked inputs stay masked, and session expiry discards
field drafts. Delete/Backspace requires confirmation to remove a field.

## Move and order

`node_move {id,parent_id?,index?|before?|after?}` moves a folder or entry to a
parent (null/omitted or vault UUID means root). `field_move
{entry_id,id,index?|before?|after?}` reorders a field within its own entry.
Specify at most one position selector; omission appends. Indices are zero-based
final positions after removing the source. UUID anchors are resolved inside the
serialized core transaction against the latest data. A self-anchor in the same
parent is a no-op. Unknown anchors, wrong parents, invalid positions and cycles
fail without changing data. IDs, masks, tags and key references are preserved.

Press `m` in Browse vault, choose a destination/position, review the preview and
confirm. Cancel changes nothing. Invalid self/descendant destinations are omitted
from the terminal picker. The native GUI retains its direct drag-and-drop controls.

## Explicit value retrieval

`field_value {entry_id,id}` returns only the selected field's ID, kind and value.
`field_values {fields:[{entry_id,id},...]}` reads 1–128 explicit references from
one authorized vault, validating the entire set before copying any values.
Missing references fail the complete request without a partial result. The core
holds the client's vault-session lock for resolution; the frontend checks its
session binding again before emitting data. SSH returns structured connection
parameters and the key UUID. Use the separate explicit `ssh_credential` command when a private key is required.

`ssh_credential {entry_id,id}` reads exactly one SSH field and returns:

```text
{
  entry_id, id, kind: "ssh",
  connection: {user, address, port?, key_id},
  key: {id, name, private_key, algorithm, fingerprint, encrypted}
}
```

It includes only that field's referenced saved key, with its stored document and
passphrase protection preserved. It never decrypts an encrypted SSH key or
returns the vault master password. The agent can then use its own SSH tooling.
This command requires password authentication or approved read/write access to
the exact field or vault. Metadata-only grants cannot use it. Key UUID export
and selecting an unrelated replacement key are unsupported. The human approval
screen explicitly warns that SSH credential reads include private keys.
Treat its private output pipe as sensitive; do not echo returned documents into
logs or use them in command arguments/environment. Revocation prevents subsequent
reads but cannot recall a key already delivered to the agent.

For one operation use `keepy-cli read`, supplying a single JSON object through
private stdin: `{vault_id,password,entry_id,id,raw?}`. It authenticates its own
connection even when the GUI is unlocked, reads the selected value and exits.
With `raw:true`, Text/Secret/URL bytes go directly to stdout without quotes or an
added newline; existing whitespace/newlines are retained. SSH requires JSON.
Errors return a nonzero status and a redacted JSON error; check status before
using the output. Do not put this input in shell history or plaintext files.
Regular persistent-session responses always retain their JSON envelopes.

Press `v` on a field to reveal it in the TUI. Enter, Escape or another action
hides it; arrows scroll. Reveals automatically hide after 30 seconds and are
cleared on session expiry/revocation. Listing, copying and opening connections
are separate explicit operations. A client can retain a value once delivered;
locking cannot revoke an already returned credential.

## Search

`search {query,max_items?}` performs a case-insensitive search with the GUI's
branch semantics: a group-name match retains its subtree; an entry-name,
field-label, unmasked-value or SSH user/host match retains that entry and its
fields. Parent groups remain as context. Masked values and private keys are never
searched. Results contain only metadata, preserve actual sibling order and are
bounded like `tree`; query length is at most 4096 UTF-8 bytes. The virtual vault
root remains available when `match_count:0` so terminal navigation can recover.
`match_count` counts retained data rows (including ancestor context), not only
direct string matches. Truncation is explicit.

Press `/` in Browse vault for live search; Enter applies and Escape cancels.
`c` clears the query and restores the prior expansion and selection. Expansion
changes while filtering are temporary. Lock/switch clears the search. `m` is
blocked while filtered; clear the query before moving or reordering.

## Tags and tag filters

`tags_get {}` returns the seven stable colors, default/effective names and display
labels. `tags_set {id,tags:["green",...]}` replaces direct tags on one folder,
entry or field; `[]` clears them. Unknown/duplicate colors are rejected. Direct
tags and resolved `tag_labels` appear in structure metadata without reading values.
`tag_names_set {names:{green:"Production",...}}` replaces the complete encrypted
per-vault override map: omitted colors, empty strings or their default names
reset to defaults. Shared validation trims names, limits them to 40 Unicode
scalars, disallows controls and enforces case-insensitive effective-name uniqueness.

`search {query?,tags:[...],max_items?}` combines color OR with text search. As in
the GUI, tag filtering runs first: tagged groups include descendants, tagged
entries include all their fields, and direct field matches retain only matching
fields plus ancestor context. Then text search operates within those branches.
Color IDs remain unchanged when custom names change.

Press `t` to edit an item's tags, `f` for temporary tag filters, or Shift-N to edit
all color names (blank resets a name). In the palette arrows select, Enter/Space
toggles colors without closing, Save applies, Clear all clears the draft, and
Escape cancels. Filters combine with live search, clear on lock/switch, block
ambiguous reordering and restore prior expansion/selection when `c` clears them.

## Named SSH keys

`ssh_key_list {}` returns UUID, name, algorithm, fingerprint and encryption status.
`ssh_key_add {name,private_key? | source_path?}` reads pasted material from the
private request pipe or a selected regular OpenSSH file (up to 8 MiB). It creates
no plaintext key copy. `ssh_key_update {id,name?,private_key? | source_path?}`
renames/replaces a key without changing its UUID or connection references.
Omitted/blank private key input keeps the saved document. Key documents are
never returned. `ssh_key_references {id}` returns referring entry/field UUIDs and
paths (up to 128, with total/truncation). `ssh_key_delete {id,confirm:true}`
rejects referenced keys and reports a referring UUID without credential values.
Malformed keys and failed writes leave the saved key usable. Encoded vault writes
are bounded to the readable envelope limit before committing.

Choose SSH keys in the root menu to list/manage, paste or import keys. All forms
are protected by the CLI's own session; private input is masked and accepts
bracketed multiline paste. Existing-key actions include details, references,
rename, replacement from paste/file and confirmed deletion.

## SSH connections

Select an SSH field and press Enter (or `s`). The TUI restores normal terminal
input and runs system OpenSSH in the current terminal, so host-key/server prompts
work on every platform. On exit it returns to the vault and releases the signing
lease. Only encrypted keys need a masked passphrase prompt; Enter connects and
Escape cancels. Listing/revealing fields never connects.
Windows requires the system OpenSSH Client optional feature.

Agents call `ssh_connect {entry_id,id,io,passphrase?}` in an authenticated persistent
session. `io:"terminal"` explicitly opens the same visible desktop terminal;
unavailable desktop services return an error. `io:"external"` returns
`{lease_id,program,args,expires_in}`. Execute that program/argv directly, without
shell interpolation, with caller-owned stdin/stdout/stderr. For headless execution,
insert `-oBatchMode=yes` before the returned arguments and choose host-key policy
explicitly; no Keepy prompt consumes JSON stdin. Missing/unknown `io` is rejected.

The returned argv references a public identity and a private owner-only one-key
agent socket, never a private-key file. Keep the JSON session open throughout the
SSH process; call `ssh_finish {lease_id}` afterward. Lock, client exit, service
failure or the five-minute lease ends signing access. This does not terminate an
already authenticated remote shell. Encrypted keys require a fresh protected
`passphrase` per connection. Neither passphrase nor key documents are returned.

## Clipboard

`field_copy {entry_id,id}` explicitly copies a field using the GUI's value format.
Press `y` on a field in Browse for the same action. Responses contain only
`copied:true`; ordinary `field_value` reads never write the clipboard. The shared
`clipboard_clear_seconds` setting controls expiry (5–3600 seconds). The helper
clears only while its NSPasteboard change count still matches its own write.

The independently authenticated broker connection owns the clearing lease; lock,
vault switch, CLI EOF or broker failure closes it and clears owned data early.
A native helper also enforces the timer, so process exit cannot abandon a secret.
On macOS the matching `keepy-pasteboard` executable must be beside the core/CLI;
it is bundled and signed with Keepy. Linux/Windows use a Rust helper subprocess
started by the CLI/core itself. It clears its own clipboard write on TTL or parent
EOF. It checks a unique lease marker on Windows and Wayland, or selection ownership
on X11. A later clipboard write is preserved. Development: `bash scripts/build-cli-helper.sh`.
`KEEPY_PASTEBOARD` selects a named pasteboard for isolated integration tests.

## Open a URL

Press Enter (or `o`) on a URL field to open it in the system default browser. Agents use
`url_open {entry_id,id,confirm:true}`. Both routes revalidate the current field,
HTTP(S) scheme, host and port before invoking macOS's default browser through the
native helper. Masked URLs are usable only in the authorized session; neither
confirmation nor success/error feedback displays the saved address. The response
is `{opened:true}`. Retrieving `field_value` is separate and never opens a browser.
Addresses go through protected stdin, without shell interpolation or command-line
arguments. Browser launch failure leaves vault selection and data unchanged.

## YAML import

`yaml_import {source}` accepts YAML through protected JSON stdin;
`yaml_import {source_path}` reads one regular UTF-8 file up to 8 MiB. Exactly one
source is required. In the root menu choose Import YAML, then Selected file or
Paste YAML. Pasted contents are masked and support bracketed multiline input.
Save imports; Escape cancels. TUI stdin remains its keyboard input, so use paste
or the machine interface for piped documents.

Imports always **append at the vault root**, independently of tree selection,
and preserve existing data. The shared importer detects nested folders/entries,
password-like labels and HTTP(S) URL labels, preserving Unicode and multiline
values. One atomic transaction commits the whole document. Responses report
`root_count`, up to 128 `root_ids`, `truncated`, `destination:"vault_root"` and
`mode:"append"`. Parse/validation/write failure leaves the vault unchanged;
errors and summaries contain no YAML excerpts or credential values.

## Vault name and master password

`vault_rename {name}` targets the UUID in the authorized session. It keeps the
vault UUID, file location and all item/key IDs. Shared name/uniqueness rules apply.
`vault_password_change {current_password,new_password,confirmation}` verifies the
old password and atomically rewraps the same data key. Successful change locks
this session; other clients lose authorization when they next refresh. Touch ID
bindings are invalidated as in the GUI. Existing backup files retain their old
passwords. Validation/write failure keeps the old password and session usable.

Choose Vault management in the root menu for Rename or Change master password.
All passwords are masked; Save commits and Escape cancels. Machine inputs use
protected JSON stdin. Successful password changes return `password_changed:true`
and `unlocked:false`, with no password or credential values.

## Preferences and activity

`preferences_get {}` returns `local_shared` security intervals and the authorized
vault's encrypted `tray_tags`/`tag_options`. `preferences_update` accepts either
or both `auto_lock_seconds` (60–86400) and `clipboard_clear_seconds` (5–3600).
Updates preserve omitted fields and GUI appearance/login preferences atomically.
`tray_tags_set {tags:[...]}` changes only the current vault's encrypted tray filter.
Choose Preferences in the root menu for security intervals or the tray-tag palette.
Lock/switch discards local drafts; encrypted preferences require authorization.

Successful explicit data commands count as agent activity. `activity {}` is an
explicit keep-alive for an authorized user-approved operation. `status`,
`capabilities`, `vault_list`, `preferences_get`, and internal TUI refreshes do not
renew inactivity. Actual TUI key input renews activity. Polling metadata through
`status` therefore cannot keep a session unlocked. Expiry is checked before
commands as well as by the shared monitor. The monitor also invalidates changed
master-password sessions and their SSH/clipboard resources without waiting for
their next request. Idle timers belong independently to each client.
The desktop **Never** option only exempts the desktop vault from idle locking.
The numeric interval still applies to CLI sessions, agent access and reusable grants.

Liquid Glass, appearance, login items, desktop shortcuts and Touch ID enrollment
remain GUI capabilities; CLI preferences do not claim to apply those settings.

## Agent approval without a master password

An agent can use the standard CLI session without receiving a master password.
Approval defaults to CLI and works without a desktop app. The human runs
`keepy-cli approve` in their own terminal, or opens **Agent access** in the TUI.
The approval terminal must stay open while its foreground grants are in use.
It displays pending requests and active grants, with explicit review and revoke
controls. No password prompt is ever inserted into the agent's stdin.

1. Start `keepy-cli session` with private stdin/stdout. Use `vault_list` to select
   the intended public vault UUID. Obtain field UUIDs from the human when
   requesting individual credentials; they can copy them from Keepy's reference
   view. Agent labels are unverified text.
2. Send a version-1 request, for example:
   ```json
   {"version":1,"id":10,"command":"access_request","params":{"vault_id":"VAULT_UUID","scope":{"operation":"read","resources":["FIELD_UUID"]},"lifetime_seconds":300,"label":"Build agent (unverified)"}}
   ```
   Replace placeholders with real UUIDs. Supported scopes are `metadata` of `[VAULT_UUID]` (names, types, paths and IDs only, without credential values, SSH connection parameters or saved keys), `read` of exact field
   UUIDs, `read` of `[VAULT_UUID]` (all vault credentials), or `write` of
   `[VAULT_UUID]` (read and modify all vault data). Writes never grant security
   administration, approval management, clipboard, browser or SSH side effects.
   Granular group/entry write scopes are rejected. Parent names needed for field
   navigation accompany field metadata; other fields and values are hidden.
3. The service returns `pending` and an unguessable `request_id`, even when no GUI
   is running. In `keepy-cli approve`, the human sees the vault, requested scope,
   and time remaining. **Deny request** works while the vault is locked. To grant
   access, choose **Unlock to approve**, enter the masked master password, review
   the exact field paths, and explicitly choose **Approve access**. Passwords stay
   in the human terminal and its private core connection.
4. Poll `access_status {request_id}` on the **same connection**. It returns
   `pending`, `approved`, `denied`, `expired`, `revoked` or `cancelled` immediately.
   Pending requests expire after at most 120 seconds; grant duration is 15–3600
   seconds. `approved` includes this connection's new `vault_id`/`session` receipt.
   Use that receipt on ordinary `field_value`/`field_values` or permitted data
   mutations. Passwords and unlock keys never appear in the receipt.
5. Call `access_cancel {request_id}` to cancel/release access. The human can revoke
   active grants in Agent Access. The maximum grant duration, idle expiry,
   requesting-client disconnect/lock/switch, approving human CLI/GUI lock/switch/disconnect,
   service restart and password change all invalidate affected access. Renewing
   activity cannot extend the approved grant deadline. A new approval gets a new
   session generation. Status/cancel calls never wait for human input; polling
   every 0.5–2 seconds is sufficient and does not renew inactivity.

Consent is checked by the shared Rust service, including raw core protocol calls;
CLI wrappers cannot broaden it. Requests cannot be claimed by another connection,
and approvals cannot be replayed. Field grants follow exact UUIDs through moves
and renames. Their metadata contains no credential values; explicit reads return
only the permitted fields. Search in grant metadata matches visible labels/paths;
reading values remains explicit. Full-vault write scope includes new objects in
that same vault. Existing password-based human CLI authentication remains separate.

Optional desktop approval uses `approval_channel:"gui"` in `access_request` and requires the matching desktop app. CLI requests never automatically open its consent panel. Password-authenticated clients can also use `access_list`, `access_decide {request_id,approve}` and `access_revoke {request_id}` with their own session receipts; delegated agents cannot manage approvals.

If a request expires while the approval terminal is locked, request again.
If the requested fields were deleted, the human must reject the obsolete request
and supply current UUIDs. Revocation cannot recall already delivered values.
Same-user malware can observe or manipulate that user's processes/UI; this local
consent flow is not a sandbox against a compromised OS account.

## Pre-issued reusable agent access

Run `keepy-cli grant` in a human terminal, or choose **Reusable agent grants** in
its main menu. Unlock with the master password, choose metadata, selected fields,
all-vault read or all-vault write, set a label and duration (15–3600 seconds), and
review the scope before choosing **Create private grant file**. The issuing
terminal may close after creation. A broker-owned unlocked session remains in
memory while this grant is live; its idle timer is renewed by authorized agent
activity, not by passive status polling.

The CLI returns the path of a new owner-only file in Keepy's `grants` directory.
This file contains a bearer capability, not credentials or a password. Keep it
private: anyone able to read it under your account can claim its allowed scope.
The capability never appears in command arguments, environment or CLI output.
For an existing password-authenticated private JSON session, issuance is also
available as `access_grant_create {scope,lifetime_seconds,label}`.

An agent starts its own `keepy-cli session` and sends:

```json
{"version":1,"id":1,"command":"access_claim","params":{"grant_file":"/absolute/path/from/issuance.json"}}
```

The response supplies that connection's `vault_id`, `session`, `request_id` and
original expiry, for use in subsequent requests. Multiple claims have independent
connection receipts. `access_cancel` releases only the current claim. Claims never
extend the original grant deadline or allow broader scope. Agents cannot issue,
list or revoke reusable grants.

Humans can inspect/revoke through **List / revoke grants**, or use
`access_grant_list {}` and `access_grant_revoke {grant_id}` with their own unlocked
session. `access_grant_revoke {all:true}` revokes all reusable grants for this
vault. Explicit **Lock current vault** also revokes all its reusable grants and
claims, while separate password-authenticated clients remain independent.
Expiry, retained-session inactivity, password changes and broker restart revoke
access. Files left after revocation are inert and can be deleted. Restart/reboot
never automatically unlocks a vault from a saved capability file; the human must
unlock and issue a new grant. Already delivered values cannot be recalled.

## Concurrent edits

Authenticated core views carry an opaque revision from the encrypted payload's
random nonce; it is not a credential hash. GUI entry/group and key drafts capture
that revision. Their conditional saves are checked under the same service gate as
the atomic write, so an older editor cannot erase a newer CLI commit. A conflict
keeps the draft open and reports that data changed. Cancel/reopen to review the
latest data before saving. GUI preference drafts similarly compare their base
settings, while CLI preference patches preserve omitted keys. CLI node/key
operations also guard the gap between snapshot validation and commit. Unrelated
vault changes can conservatively cause a conflict; explicit field patches remain
atomic and preserve omitted fields. Terminal metadata and conflict notices wrap
in narrow windows, with vertical scrolling for complete UUIDs and guidance.
