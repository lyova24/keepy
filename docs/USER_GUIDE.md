# User guide

Keepy 2.2.2 requires macOS 14+. All credential data stays on your Mac.

## Vaults and navigation

On first launch, enter a vault name and a master password of at least eight
characters, then confirm it. There is no password recovery. Existing vaults
appear in the unlock screen: choose one, enter its password, and press Return.
Create another through File → New Vault or the toolbar’s + menu.
Switching vaults locks the current one and requires the next vault's password.

![Unlock screen with the Documentation Demo vault and an empty master password input](images/unlock.png)

*Select a vault and enter its master password. This is a synthetic demo vault.*

One compact tree contains nested groups, entries and their fields. Use the disclosure triangles
and arrow keys to navigate. Return expands or collapses a group or entry. Double-click an entry to edit it. Command-E edits
the selection. Right-click for field actions, editing and deletion. The toolbar’s + menu is
the single on-screen place to create entries, groups and vaults. Backspace requests
confirmation before deleting a selected item and its contents.

Command-N creates an entry and Shift-Command-N creates a group. New items use
the selected group, or the selected entry's parent, as their destination.
Drag a tree item onto a group to move it inside, or between rows to reorder.
Moves that create cycles are rejected. Search matches names, labels, visible
values, and SSH connection metadata. Masked values are excluded. Clear search
and tag filters before rearranging the tree so all destination positions are
visible.

## Touch ID

On a Mac with enrolled Touch ID, a provisioned signed build can unlock each
vault using biometrics. Unlock with the master password first, then choose
**Settings → Current Vault → Touch ID**. Enter the current
master password, choose Enable Touch ID, and approve the native macOS prompt.
Enrollment is complete only after a biometric-protected Keychain read succeeds.

After locking, select that vault and choose Unlock with Touch ID. Every unlock
requires a fresh native authentication. Cancelling leaves the vault locked;
the password field remains available. No prompts appear automatically. To remove
the enrollment, unlock the vault and choose Disable Touch ID on the same settings page.

Enrollment belongs to this vault on this Mac and is not synchronized or included
in a vault backup. Renaming the vault retains enrollment. Changing its password
protection invalidates the old enrollment; unlock with the current master
password and set up Touch ID again. Adding or removing enrolled fingerprints
also invalidates the protected Keychain item. If Touch ID is locked or otherwise
unavailable, use the master password. This is not password recovery: keep the
master password available separately, including for older backups.

Ad-hoc builds do not have the provisioning needed for biometric Keychain access.
Their Touch ID settings page explains the limitation and password unlocking continues
to work. Hover over the information icon on the Touch ID settings page to
see an explanatory tooltip. See [Touch ID design and verification](TOUCH_ID.md) for signing setup
and release checks.

## Colored tags and filtering

![Keepy main window with nested groups, colored tags, and masked credential fields](images/main-window.png)

*Expand an entry to see its fields in the same tree as its parent groups.*

Groups, entries, and individual fields can carry several colored tags: Red, Orange, Yellow, Green,
Blue, Purple, and Gray. Tags appear next to each item's name or field label and stay with the
item after renaming, editing, or moving it. Tags are stored inside the encrypted
vault; existing items start with no tags.

Choose colors under Tags in the group or entry editor, then Save. Use Clear to
remove all draft tags. Right-click an existing item and open Tags to toggle a
color immediately or choose Remove All Tags.

Choose **Settings → Current Vault → Tag Names** to give
the seven colors custom names for this vault. The editor prefills saved names. Use **Save** to
apply changes or **Cancel** to keep the saved names. **Reset** beside a color,
or an empty field, restores its default name when saved. Keyboard navigation
works through the fields and buttons; Return saves and Escape cancels.

Names are trimmed and limited to 40 Unicode characters (Unicode scalar values).
Control characters and line breaks are not allowed. Names must be unique without
regard to case, including the effective default names of other colors: for
example, Green cannot be called Blue while Blue still uses that name. Invalid
input shows an inline message and disables Save. A failed write keeps the old
names and assignments; correct the error and retry or Cancel.

Custom labels include the color, such as **Production (Green)**, in menus,
filters, tooltips and accessibility labels. The tree keeps its compact colored
indicators. Renaming immediately updates an active filter's description while
its selected colors and matches stay unchanged. Names persist encrypted across
lock/unlock and restart and are independent between vaults. Older vaults use the
default color names until you customize them.

Open Filter by Tags beside the search field and select one or more colors. An
item matches if it has any selected color. A tagged group includes its
descendants; an entry tag includes all its fields. Direct field matches keep
only those fields, while parent entries and groups preserve their location. Press Shift-Tab from the search field or vault tree to open
the filter using the keyboard. Use the arrow keys to move between colors and
Return to toggle the highlighted color; the popover stays open for selecting
several tags. Tab and Shift-Tab also navigate the palette. When filters are
selected, Clear Tag Filters follows Gray and can be activated with Return.
Escape closes it and returns focus to the control that opened it.
The initial highlight is the first selected color, or Red when no filters are
selected. These controls also work after opening the filter with the mouse.

Combine tag filtering with text search to narrow those results: a displayed item must
also match the search, or contain a descendant that does. Search still excludes
masked values; a group-name search keeps the matching subtree. Clear filters
from the filter popover or active-filter strip to show the full tree again.
Search expands matching groups and entries temporarily. Clearing the search
restores the expansion you had before filtering; repeated queries do not change
that saved state. If a tag filter is still active, its ancestor groups stay open,
while entries opened only by search collapse. Manual expansion changes made
while filtering are temporary too.
Locking or switching vaults clears both search and selected filter colors.

![Search for demo combined with the Green tag filter, showing the matching server and ancestor groups](images/tag-filter.png)

*Combine text search and colored tags while keeping the matching entry's location visible.*

## Entries and fields

Expand an entry to see its fields directly beneath its name. Click a value or its Copy button to copy it.
The eye explicitly reveals or hides a masked value. The URL button opens a
validated HTTP(S) address in your default browser. Select fields with the
keyboard: Return copies Text/Secret fields, opens URLs, or connects SSH fields.

Drag a field between its siblings to reorder it without revealing secrets.
Use Edit to change the name, field labels, kinds, values, and masking. Text,
Secret, URL, and SSH are supported. Secret defaults to masked; Text and URL can
also be masked. Text values support multiple lines. In the editor, drag the grip
to reorder fields, use the trash button to remove one, and Add Field to add one.
Drag Move draft into the tree to choose a destination for an unsaved entry
or group. You can also drag the draft’s tree row. The inline editor stays open with all unsaved values. Save encrypts
and persists the complete edit. Cancel discards the draft; edited entries and
groups request confirmation before discarding changed names, fields, ordering,
or tags.

![Entry editor with Green and Blue tags, a Text username, and a masked Secret password](images/entry-editor.png)

*Choose a field type and masking independently. The secret stays masked while editing.*

**Settings → Current Vault → SSH Keys** lets you paste or import named OpenSSH private keys. Existing
keys display their algorithm, fingerprint and encryption status. Leave the key
box empty when renaming a key; a replacement keeps all connection references.
A referenced key cannot be deleted until its SSH fields are removed or updated.
SSH fields store user, host, optional port and a key reference. The Terminal
button launches the system OpenSSH client through an ephemeral one-key agent.
Encrypted OpenSSH keys request their passphrase for each connection. Host-key
confirmation and server prompts remain in Terminal. SSH failures stay visible
until Enter is pressed. Agents stop on locking, exit or their bounded timeout.

File → Import YAML (Shift-Command-I) opens the native file picker and imports
nested groups and entries into the unlocked vault. The importer identifies
password-like values and URLs automatically. Existing contents are retained.

## Tagged credentials in the menu bar

Unlock a vault and choose **Settings → Current Vault → Tray Tags**.
Each color has its own **Show in tray** switch; all start disabled.
Save your selection to this vault. The settings are encrypted with the vault,
persist after restart, and are independent of the current search/tag filter.

You can tag a specific field, such as Password, without tagging its Username
neighbor. Use the **Tags** picker inside each field in the entry editor, or
right-click the field in the tree and choose **Tags**. Colored dots beside the
field label show its direct tags. The tag filter also finds individual fields.
Existing vaults start with no field tags; editing or reordering preserves them.

The menu bar first shows a collapsed submenu for each enabled tag, with its
name and a colored marker. Open a tag group to see its matching fields; the
main menu stays compact even with many credentials. Tags on an
entry include all of its fields; tags on a group include every field below it.
A field matching several enabled colors appears once inside each matching
tag group. Empty groups explain that no credentials match that tag. Entry names,
field labels and group paths identify each item; credential values never appear
in the menu.

Selecting a field performs the same action as **Return** in the main tree:
text and secrets copy to the clipboard, URLs open in the browser, and SSH fields
connect in Terminal. Successful actions leave the Keepy window and its selection
unchanged. Copying retains automatic clipboard clearing. An encrypted SSH key
opens Keepy's existing passphrase prompt; errors also bring the window forward.
Finish open editors and unsaved Settings before using tray actions.

The list updates when tags or their tray settings change. It explains when no
colors are enabled or no credentials match. Locking removes all credential names
from the menu; unlock before using quick access again. There is no separate
favorite flag or favorites list.

## Rename a vault or change its password

Unlock the vault, finish or cancel any open editor, then open
**Settings → Current Vault** (also reachable through **Current Vault Settings…**
in the Vault menu, toolbar vault picker and menu bar).

- **Vault Details** prefills the current name. Names are trimmed, must contain
  1–80 characters without control characters, and must be unique without regard
  to case. Cancel or an unchanged name leaves the vault untouched. Renaming keeps
  its UUID, file location, password and contents.
- **Master Password** asks for the current password, a new password of
  at least eight characters and matching confirmation. The new password must
  differ from the current password. After the atomic save, Keepy locks the vault;
  unlock with the new password. Entries, groups, tags, field order and SSH keys
  are preserved. A failed validation or save keeps the original password usable.

**Existing backup copies keep the password used when they were created.**
Changing the current vault does not change those copies. Existing Touch ID
permission becomes invalid; unlock with the new password and set up Touch ID
again. There is no password recovery.

## Settings and desktop behavior

Open Settings with Command-Comma. **General** contains app preferences. The
**Current Vault** section appears only while a vault is unlocked and includes
Vault Details, Tag Names, Tray Tags, SSH Keys, Touch ID and Master Password.
These pages edit settings inside the same window, with their own Save/Cancel
controls. Unsaved changes prompt before switching pages or closing Settings;
Cancel restores the saved values. Locking, switching vaults or changing the
master password clears the vault's drafts and hides the section. App preferences
remain available while locked. Manage SSH Keys from an entry editor opens this
same window and preserves the entry draft; finish that draft before changing
other vault settings.

In **General → Menu Bar**, **Show full credential names** controls whether
credential items include their entire folder path. It is off by default, so the
tray shows just entry and field (for example, Server › Password). Full mode adds
the folder chain. Labels are bounded in width; hovering always shows the full
entry, field and path to distinguish matching short names. This preference is
saved on this Mac and applies immediately to every vault, without Save. It does
not change tags, grouping or credential actions.

Choose System, Light or Dark appearance in General.
On macOS 26+, Liquid Glass enables a translucent background across the main and
Settings windows, including the title bar, and native glass surfaces. The
background blurs content behind the window while text and controls remain
sharp. Disabling Liquid Glass or enabling macOS Reduce Transparency restores
an opaque window. Native system controls retain their macOS styling.

Under **Settings → General → Security**, **Lock after inactivity** measures time
without activity in the desktop app. Choose a preset, **Custom** for an interval
from 1 minute to 24 hours, or **Never** to keep the desktop vault open when idle.
The default is 5 minutes. CLI and agent access retain their own inactivity limits.
The **Lock vault when the computer locks** switch is on by default and locks the
vault immediately when macOS locks the screen. Display sleep by itself follows
the inactivity setting. Manual locking works with any combination of settings.
Unlocking your Mac leaves a locked vault closed until you unlock it in Keepy.

Clipboard clearing can be set between 5 seconds and 1 hour. Clearing applies only
while the clipboard still belongs to the app. Copying unrelated content prevents
its removal.
Shift-Command-L locks immediately. Closing the window keeps the app in the menu
bar. The menu bar offers Open, Lock, Settings and Quit; quitting locks first.
Press **Command-F8** from any app to open this menu, then use the arrow
keys and Return to choose an action, or Escape to dismiss it. If the top row
controls media, hold Fn as well to send F8. In **Settings → General →
Keyboard Shortcuts**, click the shortcut and press a new combination with Control,
Option or Command. Escape cancels recording. You can disable the shortcut or
reset it to the default. These changes apply immediately and are saved on this
Mac; they do not require the Save button. If a combination is unavailable, choose
another one; the previous setting is retained.

Launch at login uses macOS Login Items and starts hidden in the menu bar. If macOS requires approval, Settings
provides a link to the system Login Items page.

![Keepy Settings showing the theme selector, Liquid Glass switch, locking, and clipboard options](images/theme-settings.png)

*Choose System, Light, or Dark in General → Theme; Liquid Glass is a separate option on macOS 26+. This screenshot predates the Current Vault sidebar.*

## Diagnostic log

Choose **Keepy → Show Diagnostic Log** to find the journal. Keepy records failures
such as service startup errors, rejected requests, unexpected process exits and
update failures. It records when the window or a vault service request stops
responding for about ten seconds, and records recovery when it occurs.

The journal is stored on the Mac at `~/Library/Logs/Keepy/execution.jsonl`.
It keeps the current file and one previous file, each limited to 1 MiB. Entries
contain event codes and diagnostic metadata such as version, time and status.
Passwords, vault data, request arguments and error messages stay out of the
journal. macOS DiagnosticReports can provide a separate report after a crash.

## Backups

Back up the entire `~/Library/Application Support/Keepy/` directory,
including config.json and vaults. Vault display names and preferences in the
registry are unencrypted; all vault contents and SSH key documents are encrypted.
Keep each master password available separately. Copying only a vault file does
not preserve the registry. There is no cloud backup or recovery service.
