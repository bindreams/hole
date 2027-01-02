# Privileged code in folders a user may own

The {term}`bridge` runs as root or SYSTEM, yet some of what it reads and writes sits under the interactive user's
profile: the state directory when the bridge is started by hand, the log directory, the update marker. The user owns
every folder on such a path, so the user can replace any component of it between two calls.

The Windows install folder, `%ProgramFiles%\hole`, is not one of these; an install made by 0.7.1 or earlier can be in a
folder that is.

## The threat

A path call (`create_dir_all`, `chown`, `rename`, `remove_file`, `File::create`) resolves the whole path again each time. A
user who swaps a folder for a symlink between two calls sends the next call anywhere the bridge can reach: a `chown` of
`/etc`, a write over a system file, a read of a file the user could not open. Every rule below removes one such step.

{src}`util::dir::Dir <crates/util/src/dir.rs>` implements the rules once. Use it and do not re-derive them. Its module
doc is the reference for the mechanics (`openat` with `O_NOFOLLOW` on Unix, `NtCreateFile` relative to the parent handle
on Windows).

## The rules

1. **Walk through handles.** Open the directory once, one component at a time, each relative to the handle already held.
   Every later step names a file by one name *inside that handle*.
1. **Give the walk the path as it was given.** Never `canonicalize` or `realpath` a state or log directory first: that
   follows every link with no rule, so a user's link to a folder of root's has become the folder's own name by the time the
   walk judges it. `std::path::absolute` makes a path absolute without following anything.
1. **Follow a link only under the ownership-transition rule** (next section).
1. **Never follow the final name.** A file operation opens its name with `O_NOFOLLOW` (Windows
   `FILE_OPEN_REPARSE_POINT`) and creates with `O_EXCL`. A link at that name is renamed, linked or unlinked as itself and
   never read or written through. A FIFO there is not waited for, and reading anything that is not a regular file is
   refused.
1. **Write only to a file you made, or one the expected owner already owns.** A file kept at a name across runs, the log,
   is opened with `Dir::append_own_file`: created with `O_EXCL`, or an existing file taken only if it is the owner's with no
   other name. Anything else at the name is unlinked and replaced, never written through, and an existing file's owner and
   mode are left alone.
1. **Read through the handle too.** A privileged read of a fixed name is `ReadDir::read_vouched` after the same walk
   (`VersionedFile::observe` does this for a state file). `std::fs::read` opens by path without `O_NONBLOCK`: a FIFO the
   user plants at the name would hang the bridge before it serves, a link to `/dev/zero` is read without end, and a link is
   read as any path the user names. A read by path stays where the reader is the unprivileged app, and for the files an
   update request names, whose path is the caller's to choose and carries no trust: `util::dir::open_regular` opens it as
   the system resolves it, waits for no FIFO, and refuses anything but a regular file on a disk. Code that only
   reads holds a `ReadDir`, which has no method that writes, renames or removes.
1. **Remove and move aside through the handle.** A state file is removed by `VersionedFile::update` with
   `Change::Remove` and moved aside by `Change::MoveAside` or `Dir::rename_noreplace`, never by `std::fs::remove_file` or
   `rename` on a path. The same holds for the stale socket (`socket::remove`, `util::dir::make_dir_and_free_name`), whose
   folder can be one a person named with `--socket-path`. The process must be able to add a file to the folder before it
   removes the old socket. A socket's bind,
   and the mode or ACL set on it afterwards, still name it by path, because no platform binds relative to a directory
   handle. The bridge is the only process that sets them, on its own socket: `hole bridge grant-access` asks the
   running bridge to set them again and never touches the socket itself.
1. **Set mode and owner through the open file.** `fchown`, `fchmod` and the Windows ACL go to the handle of a temp file,
   before it is renamed into place (`Dir::write_atomic`, `Dir::stage`). A folder is handed over the same way by
   `Dir::secure`, and a file already in the folder by `Dir::take_file`, which refuses one with a second name. On macOS a
   folder whose access list must go has it taken off by a call of its own (`Dir::clear_access_list`).
1. **Close a folder before listing it for removal.** `Dir::remove_tree` makes each directory of the tree its own account's,
   with mode 0700 and no access list, and only then lists it, once. The folder the tree is in must already be one others
   cannot change.
1. **Never touch a path after a rename.** Once the temp file has its final name the writer does nothing to that name, so a
   name swapped for a hard link or symlink afterwards changes nothing.

## The ownership-transition rule

A link is followed only if the walk never moves from a folder an unprivileged user owns into one somebody else owns. The
rule is systemd's `chase()` with `CHASE_SAFE`, tightened in two places, and it lives in one place,
{src}`crates/util/src/dir/trail.rs` (`Owner::may_enter` and `Trail`), decided on each link and never at a call site.

- **A link is judged by its own owner** as well as by the folder it sits in. A link the system owns (root; on Windows
  SYSTEM, Administrators, TrustedInstaller) is followed in a folder the system owns (macOS's `/var`, `/tmp` and `/etc`,
  hence `temp_dir()`; Windows's `C:\Documents and Settings`), and refused in a user's folder, where it can only be a hard
  link the user planted.
- **A link a user owns binds the walk to that user.** The walk may pass through anyone's folders, since an absolute target
  restarts at the root, but it creates only in folders that user owns and ends only in one. A user's link to their own
  relocated profile is followed. Their link to `/etc` is refused, and so is a link whose target is another user's.

Without the second tightening, a link a user plants in a folder the system owns (`/tmp`) leads anywhere: systemd's own check
lets any step away from a system-owned folder pass and never sees who owns the link.

```{dropdown} Two more properties of the walk
**A bound.** The walk follows at most as many links as the OS follows in one path (`MAX_LINKS`: 40 on Linux, 32 on macOS, 63
reparse points on Windows), which also ends a loop. A user plants the links and each can name the next several times, so
without a bound a chain of forty costs exponential time in a process that runs as root.

**Hand-over.** A folder the walk makes below a user's link is given to that user at once, because a folder the bridge
made is the bridge's on disk and the next walk through the link would refuse it. The user owns the parent, so the name can
be swapped between making the folder and giving it. The hand-over therefore opens the name once (Unix `O_DIRECTORY |
O_NOFOLLOW`), requires the handle to be a directory the bridge itself owns, and gives that handle (`fchown`). On Windows
the owner is set through a handle re-opened for the purpose and compared with the made one, which takes the restore
privilege an elevated token holds.

On Unix a folder made on a path with no user's link is given, the same way, to the owner the caller names. With no owner
named, and on Windows, it is left as its maker's. A folder SYSTEM made there is Administrators-owned, and if a user later
puts a link they own above it, the walk refuses it on every start after.
```

## The bridge's own folders

`own_folders::prepare` ({src}`crates/bridge/src/own_folders.rs`) judges the state folder and the log folder of a bridge,
makes a missing one, and takes one that is not right if the caller allows it. `hole bridge run` without `--service` calls
it before it opens its log and before it binds its socket. [What it accepts and what a person
sees](../bridge-cli.md#the-directories-of-a-bridge-run-by-hand) is on the commands page.

- **Everything is looked at before anything is done.** One folder that is refused keeps the other from being made or taken.
- **What a folder must be** is decided per kind of folder (`FolderKind`) and platform: `as_made` in
  {src}`crates/bridge/src/own_folders/macos.rs` and {src}`crates/bridge/src/own_folders/windows.rs`. On Windows the
  folder must also let this process add files, which an entry that denies can prevent. An entry that only new files
  inherit counts like any other, and an entry of a type the code does not read is an error. If the members of
  Administrators cannot be listed, an account that may be one is not trusted, and what is said of the folder names the
  error (`Mismatch::administrators_unlisted`): the bridge has no log yet.
- **Unlike a failed read of its owner, mode or access list, a failed name lookup does not make a folder unusable.** The
  account is shown by its SID or number.
- **A folder comes before one whose path goes through it**, when they are made and when they are taken. A folder made on
  the way to another does not get its own kind's permissions. In a folder that others can still change, they can put
  another folder at a name below it that was taken already. The order is read from the walk that opens the path
  (`util::dir::Route`): the folders it goes through, and how many are missing. The text of two paths does not tell it, as
  links and letter case give one folder many paths. A path that leaves a missing folder by `..` is refused, as macOS
  itself refuses it: two such paths can each lead through the other's folder, and no order is then right.
- **A take that locks works through the one handle that was judged**, and in this order: hold `bridge-liveness.lock` in
  the folder; judge the folder again; make it this process's alone; check that the lock's name still is the locked file,
  and lock what is there if not; take the lock file; rename the crash records and take Hole's other files, by name; give
  the folder its owner and permissions; judge it once more. While it is this process's alone the folder still counts as
  wrong (on Unix by its sticky bit, on Windows because no one has full control of it), so a take that is cut off is done
  again.
- **On Unix the owner is read again once the access list is gone** (`Dir::close_to_others`). An entry of the list could let
  someone take the folder back after its owner was set. If they did, the take fails.
- **Every take holds the lock, except one of the service's outer or log folder**, which changes only the folder itself.
  A log folder of a bridge run by hand is locked too, as it may be the state folder of a running bridge. The lock file
  is opened or made with no look at its owner ([file lock](file-lock.md#cross-process-locks)).
- **After a take a bridge can lock the folder.** What is at the lock file's name and is not a plain file with that one name
  is renamed once the folder is this process's alone, and a new lock file is made. On Unix the old file stays locked
  meanwhile. Windows cannot rename a locked file, so there the old lock is dropped first and a bridge that takes it in
  between makes the rename fail.
- **Two states are closed without the lock**, as it can be had only after that: something else than a file is at the
  lock's name, or there is no lock file and the folder's owner has no right to make one.
- **A take that fails leaves the folder closed.** Another take may be at work in it, so its old owner and permissions are
  not restored. The message says what the folder was and what it is, or that it was left as it was. What a take changed is
  recorded as it is done (`Taken`): two access lists can read the same and differ.
- **One folder that is both** is taken once, as the state folder, whether one path or two lead to it.
- **Which files are Hole's** is one table, {src}`crates/bridge/src/own_folders/files.rs`, with the folder each lives in: a
  take of a log folder leaves the files of a state folder alone. A file the bridge starts to keep in either folder needs a
  line there: a test runs each writer listed in {src}`crates/bridge/src/dir_writers_tests.rs` and fails for a file a take
  does not know. A file with one fixed name is looked up by that name, so the volume decides which spellings are the same.
  The logs and the crash markers are found in a listing, in any letter case. So are the backups of a file that could not
  be read (`<name>.unreadable.bak`), which are taken like a setting, and the superseded DNS records, which are crash
  records, and what a store that was cut short left (`.<name>.<pid>.<n>.tmp`), which is taken like a setting.
- **A crash record that cannot be renamed ends the take** if it is a file. The bridge reads nothing else at such a name, so
  a folder there is left and listed. A long name is cut short to make room for `.set-aside`.
- **A take that fails says what it did.** `FoldersError` carries the folders already taken, the one it was at with the files
  changed in it, and the path of the file it failed at.
- **No access list is propagated.** Windows can apply a folder's new list to everything in it; this code sets it on the
  folder alone (`Dir::set_security`), as a folder a person named can hold more than Hole's files.

### One way into a state folder

Every bridge, and every command that uses the records in a state folder, goes through the same steps. The second and the
third take a value that only the step before makes, so neither can be done alone. That the rest comes last is the order in
each entry point:

1. **Judge the folder**, and repair it where that is allowed. This gives a `JudgedState`, the open folder
   (`own_folders::prepare` for a bridge run by hand, {src}`crates/bridge/src/own_folders/service.rs` for the service's).
1. **Take `bridge-liveness.lock` in that open folder, then look the path up** and compare. This gives a `JudgedLock`.
1. **Migrate** the records of an older release (`StateFolder::open`, {src}`crates/bridge/src/state_folder.rs`). This gives the
   `StateFolder`, which a bridge holds until it ends.
1. **Everything else**: recovery, the settings, the target, a release that uses the cover's records.

A `BridgeLiveness` alone only keeps bridges out. A take holds one, and so does a release over a wrong folder or over the
folders of other bridges. It gives no `StateFolder`, so nothing is migrated in any of them.

### The folders of the installed service

The service checks its own three folders at every start and repairs them with the same take
({src}`crates/bridge/src/own_folders/service.rs`):

| Folder           | Windows                     | macOS                | `ServiceFolder` |
| ---------------- | --------------------------- | -------------------- | --------------- |
| The outer folder | `C:\ProgramData\hole`       | `/var/db/hole`       | `Root`          |
| The log folder   | `C:\ProgramData\hole\logs`  | `/var/log/hole`      | `Logs`          |
| The state folder | `C:\ProgramData\hole\state` | `/var/db/hole/state` | `State`         |

No command repairs them, except that on macOS `hole bridge install` takes the state folder and the outer folder before it
[records the boot](crash-recovery.md#on-system-startup-applies-once-per-boot) there: the service it is about to start would
repair them anyway. If it cannot, the install fails. Any other command makes a missing folder it needs. It saves nothing in a wrong one, nor below a wrong outer
folder. It logs in a wrong one, or below it, only if no other account could change that folder, and changes nothing about it
(`May::MakeOrTolerate`):

| Who                                                                   | Outer folder and log folder                                                                      | State folder                                                                          | If a bridge runs in the state folder | If a folder is wrong                                                                                                                |
| --------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------- | ------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------- |
| The service                                                           | Repaired before it opens its log and its socket                                                  | Repaired right before it takes `bridge-liveness.lock`, in `StartFolders::enter_state` | Waits                                | Repairs it. If it cannot, it ends; without a usable log folder it goes on, and the dashboard tells of it                            |
| `hole bridge unlock`                                                  | Outer folder made if missing. Log folder not made: `unlock` logs in the user's own log directory | Made if missing                                                                       | Refuses                              | Outer or state folder: releases the {term}`covers <kill switch>` without their records, says what it did not save, and exits with 1 |
| `hole bridge release-covers`, `uninstall` without `--keep-covers`     | Outer folder made if missing. Log folder made only if `--log-dir` names it, as in the MSI        | Made if missing                                                                       | Refuses                              | Outer or state folder: releases the covers without their records, says what it did not save, and exits with 0                       |
| `hole bridge install`, and any other elevated command that logs there | Made if missing when the command logs there, as with the MSI's `--log-dir`                       | Not looked at; on macOS `install` repairs it                                          | Goes on                              | Goes on. It logs in the wrong folder if no other account could change it, and else has no log file                                  |

- **What is right.** The state folder is as one of a bridge run by hand, for SYSTEM or root. Other accounts may read the
  outer folder and the log folder, and do nothing else in them.
- **An outer folder, or a log folder, to which others can only add names** is closed to them and the repair is logged, without
  a notice in the dashboard. Every Windows install of Hole 0.7.2 or older has them, as `C:\ProgramData` lets any account add
  names. An upgrade's `hole bridge install` runs before the service repairs them, and logs there.
- **What is kept.** In the state folder the same files as in a take by hand: the settings and the target are taken, and the
  crash records are renamed. The records of an older release are kept like the settings, and are migrated after the repair.
  A repair does not lift a block. The files in the log folder stay as they are.
- **The record of a block on macOS.** The transient cover's rules have no label, nor have those of the kill switch of
  Hole 0.5.0 and older. Only `bridge-failclosed.json` leads to the transient cover's. When a repair renames that record,
  it leaves one of Hole's own that names no `pf` token, whatever the old one said, and the next sweep loads
  `/etc/pf.conf`, unless it adopts a standing cover.
- **A link in the place of a folder is removed**, and a folder is made. What the link led to is not looked at.
- **A folder is opened in the open folder above it**, without following a link, and the lock file, the log and the crash
  marker are opened in the folder that was judged.
- **A state file is opened by path**, so the path must lead to the folder that was judged. Its lock is taken in that folder,
  and then the path is looked up again ([one way in](#one-way-into-a-state-folder)). If it leads elsewhere, the service
  ends, and a release goes on without the records. While the lock is held the path stays: Windows does not rename a folder that an open
  file is in, and on macOS only root can rename these folders, as `/var/db` and `/var/log` are root's.
- **The lock comes before the changes a repair makes in the state folder**, so that a repair and a release never act in
  it at once. Before the lock, a repair only clears macOS flags, removes a link in the folder's place, and moves away
  what is at the lock's name and cannot be locked. The other two folders have no lock: only the service repairs them,
  and one service runs at a time.
- **macOS flags** (`uchg`, `uappnd`, `schg`, `sappnd`) are cleared from the folder and from Hole's files first. They stop root
  too. A file with a second name keeps them: they are taken off while the file is renamed and put back through the same handle.
- **A command run without elevation** judges and repairs none of these folders. If `--log-dir` or `HOLE_LOG_DIR` puts
  its log in one, it makes a missing folder where the system lets it, and runs without a log file if it cannot open one
  there.
- **Whose the state folder is decides the access list of its files** on Windows, not who writes them (`StateAccount`,
  {src}`crates/bridge/src/own_folders.rs`). The judged folder carries it to `SecretStatePlacement`, which gives the folder and
  each file with settings its list. In the service's folder that is SYSTEM and Administrators, also for a command that a
  person runs. In the folder of a bridge run by hand it is also the account that runs the bridge. The other records inherit
  the folder's list.
- **What an earlier version left in the state folder gets the same list** (`give_to_the_service`): its `hole bridge unlock` added an entry for the person who ran it. A start of the service and a release do so when they open the
  folder, for the folder, the lock file and the files a repair knows by name. A file that belongs to the folder's owner
  becomes the service's; any other file keeps its owner.
- **A release without the records** still takes `bridge-liveness.lock` in the wrong folder, and makes the file if it is
  missing, so no bridge can start until the covers are released. If the lock cannot be had there, because a link or
  something else than a file is in its way, the release goes on without it and then looks once more: if a bridge holds the
  lock by now, the command says that its kill switch may not hold, and to disconnect and connect.
- **On macOS a release without the records loads `/etc/pf.conf`**, as after a record that cannot be read. `pf` rules that
  another program loaded are dropped. On Windows it cannot prove every boot-time filter gone, and says so.
- **Without elevation a release is refused** before anything is released, made or migrated. If the process can tell that a
  bridge runs, the refusal says that instead.
- **What the log says.** Each repair is a warning, without paths. A repair of the state folder is logged when it is
  made, one of the other two folders once the log is open. A take of the state folder also logs that it has closed the
  folder, before it goes on: if it then fails, the next one finds the folder closed. Accounts are shown by SID or
  number, as looking up a name can wait for another computer.
- **What the dashboard says.** `Status` carries `folder_repair` until the service ends. It tells of a link that was
  removed, of a folder that another account could change, its owner included, and of a log folder that cannot be used. A
  folder that others could only read, and an outer or log folder that they could only add names to, are closed without a
  notice. After that, and when a start repairs a folder and then fails, only `bridge.log` tells of the repair.
- **An update is refused while the log folder cannot be used**, as its marker is in there. The service remembers what its start
  found, and an update answers with an error before it writes anything.
- **The exit code** of a service that could not repair its folders is the system's error on Windows, or 1.
- **The service is registered with `--chown-dirs`.** `--service` alone does the same, and `--no-chown-dirs` makes the
  service end instead of repairing a wrong outer or state folder; with a wrong log folder it goes on without a log.
- **An install that fails may leave no log.** If another account owns `C:\ProgramData\hole` or its `logs`, or could change what is
  in it, or a link is in its place, `hole bridge install` writes no `gui-cli.log`. If no service starts afterwards, nothing
  repairs the folder. An administrator renames it and installs again.
- **Limits.** A folder that changes while the service runs is looked at again at the next start. A program that had a folder open
  before a repair keeps its access until it ends. A program that holds one of Hole's files open so that it cannot be renamed or
  changed makes the repair fail, and one that holds the lock file makes the service wait.

## System folders Hole writes in (macOS)

The install puts the helper in `/Library/PrivilegedHelperTools` and the property list in `/Library/LaunchDaemons`, and an
update stages the next helper beside the first. What root runs is read from there, so both folders, and `/Library` which
holds them, must be ones only root can change. So must the folders on the way to the service's state folder, in which an
update stages (below). Hole never changes the owner, mode or access list of any of them: it refuses to write
(`UnsafeFolders`, {src}`crates/bridge/src/unsafe_folders.rs`) and tells the person what to do.

- **The check** is `open_folders` ({src}`crates/bridge/src/dir_ops.rs`), called by `OwnedFile::open` for these folders.
  It looks at `/Library` first, then at the folders below it; nothing above `/Library` is checked. Looking at a folder does not fail: whatever is wrong with it is
  recorded with its path (`Cause`). A cause is one of:
  - another account owns it, its mode lets others write, or its access list does (an entry that allows anyone but root
    more than reading refuses the folder; a deny entry does not);
  - a link is at its name, root's own too: the folder it leads to is not below the checked one;
  - something there is not a folder;
  - it cannot be opened, or its owner, mode or access list cannot be read;
  - it is missing and cannot be made.
- **Below a `/Library` that is a link or not a folder, or that cannot be opened or checked, nothing is looked at**
  (`Cause::hides_what_is_below`). Below one whose owner, mode or access list is wrong, the folders are looked at too.
- **Nothing is made until every folder looked at has passed.** A missing folder is then made, `/Library` before the
  folders below it, root's at mode 0755, and judged like one that was there. After one with a cause, none is made.
  It is made by `Dir::create_dir` at that mode, so its mode lets no one else change it before it is root's, and the
  entries it inherits from the folder above are taken off. What has taken its name by then is judged as it is and not
  changed.
- **Everything wrong in every folder looked at is reported at once**, each cause with its command or with what to do
  (`Cause::explain`). No remedy weakens a folder or deletes what is there.
- **A reinstall checks the folders and reads the new binary before it stops the installed bridge**
  (`open_install_target`), so a refusal of either leaves it running. The install then writes those bytes through the
  handles the check opened.
- **An update's refusal** reaches the app as the same text (`extraction_failure`, {src}`crates/bridge/src/ipc.rs`).
- **A removal checks none of this** (`remove_owned_file`): an uninstall finishes whoever owns the folder.

### Where an update stages (macOS)

An update copies its payload and unpacks it in the service's state folder. `StagingFolders::new`
({src}`crates/bridge/src/cutover/extract.rs`) gives the update its paths, and first checks `/var/db`,
`/var/db/hole` and `/var/db/hole/state`, in that order, with `open_folders`. A cause in any of them refuses the update.
The check runs before the update claims its marker, so a refused update writes nothing in the folders and removes nothing
from them, and the bridge and its connection go on.

The staging after it works by path. That is safe because only root can change a name in any of the three: a later lookup
reaches the folder that was checked. `/var` itself is a link of the system's to `/private/var`, and a link counts only at the
name of a checked folder.

A bridge run without `--service` refuses every update, whatever its state folder: it may hand the service's folder to the
person who runs it, and nothing says who can change the folders above any other one. The answer is one fixed sentence without the path, since the path can
name the person. The path is in the bridge's log.

On Windows an update stages in the install folder, and this check does not run.

## Reading a file the user might have planted

`ReadDir::read_vouched` is what a state-file read uses. One function, `may_read` in {src}`crates/util/src/dir/trail.rs`,
decides which files it reads:

- **The reader's own file**: one owned by the account the reading process runs as, in any folder and with any number of
  names. On Windows an elevated process makes files that belong to Administrators, but its account is still the person's.
  So when the app was run once "as administrator" and Administrators own `%APPDATA%\hole`, the app still reads the person's
  files in it. The service runs as the system, whose files follow the third rule: a person's file in the system's folder is
  refused to it.
- **A file of the user who owns the folder.**
- **A file of the system's with at most one name** (none, when a rename has just replaced the open file, since it then has no
  name left for a user to have planted).

Any other file is refused, for one of two reasons:

- `Refusal::SecondName`: a file of the system's with a second name. A user can hard-link any file the system can read at a
  state name, and macOS has no `protected_hardlinks`. The content is intact and is read again once the other name is gone, so
  a folder's migration (`hole_common::layout::migrate`) stops until then.
- `Refusal::ForeignFile`: a file of another account. It is not used and stays where it is. A migration goes on without it.
  A file that the process may not open or replace stops the migration instead, whoever owns it; nothing is changed, and the
  next start tries again.

A system-owned file the user *moved* into the folder keeps its owner and its one link, and is read. What the user could learn
from it is limited by the readers, which parse a file as that state's schema and never echo it: each turns its
`serde_json::Error` into a `util::parse_error::ParseFailure` (a category and a position) where the parse happens, because the
error's own text quotes the file.

The rule is for files published by rename, which therefore have one name. `ReadDir::read` skips it and is for a file that has
a second name by design. One exception: a write over a file it cannot read makes a backup link before it publishes. If the
process dies in between, or the publish fails and so does taking the backup back (`take_back_backup` in
{src}`crates/util/src/versioned_file/store.rs`), the original has two names and is refused as `SecondName`. The next
`hole_common::layout::migrate` of the folder removes a backup name that is still a second name of its live file, under the
folder's lock and before it reads anything. The read stays as strict as before: a second name of any other kind is still
refused. A filesystem with no rename that refuses to replace fails a claim, and the move-aside of an unreadable record, with
an `Unsupported` error naming the file; neither falls back to a hard link, which would leave the file under two names.

## What keeps the rules in force

Tests plant a hostile layout and check the writer. {src}`crates/bridge/src/dir_writers_tests.rs` holds every writer into a
state directory to two properties. A hard link, symlink or FIFO planted at a name it acts on changes nothing it leads to, and
the writer either takes the name over (or removes it) or refuses it with a typed refusal. A second run in the same layout,
with or without a user's link on the path, succeeds. A source file that opens a `Dir`, calls `make_dir_and_free_name` or
`append_own_file`, or writes a `VersionedFile`, and has no row in the table fails `every_file_that_opens_a_dir_has_a_row`,
so a new writer cannot skip them.

The readers have the same kind of table (`no_reader_reads_through_a_symlink_planted_at_its_name`,
`no_reader_waits_on_a_fifo_planted_at_its_name`, and `state_symlink_tests.rs` in `tun-engine`). A hard link is the file's own
inode, so only `read_vouched`'s ownership and link-count rule tells it from the file: `no_reader_reads_a_hard_link_the_system_would_not_have_made`.
A test cannot make a file the system owns without being the system, so the planted name is refused when the runner is root or an
elevated token and read when it is a user. Logging has its own: `no_state_reader_logs_a_fragment_of_a_file_it_cannot_parse`.

Five source scans close the class. Each reads every use of a function through the file's own `use` and `type` declarations
(`dir_writers_tests/scan.rs`), so a name imported, aliased, globbed or reached through a `type` alias is seen as the function it
stands for, whether it is called or only named as a value.

| Scan                                                 | Forbids                                                                                                                                                                                                                                      |
| ---------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `no_privileged_code_acts_on_a_file_by_name`          | A by-name change (`chown`, `chmod`, `remove_file`, `rename`, `create_dir`, `File::create`, `OpenOptions::new`, and their Win32 counterparts, from the list `BY_NAME`), except the sites in `BY_NAME_ALLOWED`, each with a count and a reason |
| `no_privileged_state_code_reads_a_file_by_path`      | Opening a file by path in a privileged crate, except `BY_PATH_ALLOWED`                                                                                                                                                                       |
| `no_privileged_code_resolves_a_link_before_the_walk` | `canonicalize` and `realpath`, except `RESOLVING_ALLOWED`                                                                                                                                                                                    |
| `no_state_module_logs_a_path`                        | A state module logging a path: no `.display()` or `.to_string_lossy()`, and no formatting or tracing macro that takes a binding declared as a path                                                                                           |
| `no_privileged_json_parse_keeps_the_raw_error`       | A non-test `serde_json` parse in `bridge`, `tun-engine`, `util` or `common` that does not convert its error before the next parse, except `JSON_PARSE_ALLOWED`                                                                               |

The scans are lexical tripwires over explicit lists, not a proof about every spelling. They do not see a function bound by
anything but `use` and `type` (a macro that expands to a path, a `let` that renames a function), a path through a module of
the same file that re-exports it, or a call with a qualified self. A call the lists do not name is not seen either, so a new
spelling of a by-path call needs a new row. Some rows in `BY_NAME_ALLOWED` are marked "open owner question": they wait for a
decision and are not settled.

A test of a walk plants links with `util::dir::testing` (`plant_link`, `user_dir`, `SystemScratch`), which hand what they make
to an unprivileged owner whoever runs the test. A link to a folder the system owns must be refused, a link to a folder its
own owner owns must be followed, and the same holds through each writer.
