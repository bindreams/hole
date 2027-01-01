# The account's own settings

The app keeps two things for each account: the theme, and whether the person has seen why Hole asks for administrator
rights. Start at Login is also per account, and the operating system keeps it. Every other setting belongs to the whole computer, and the bridge keeps it. The files are in the account's own
folder, `%APPDATA%\hole` on Windows and `~/Library/Application Support/hole` on macOS, and only the unprivileged app uses
them.

| File            | What it holds                                                                                            |
| --------------- | -------------------------------------------------------------------------------------------------------- |
| `ui.json`       | The two settings, a `VersionedFile` of `Role::Config`.                                                   |
| `layout.json`   | The folder's layout number.                                                                              |
| `settings.lock` | The folder's lock. It holds no data.                                                                     |
| `config.json`   | The settings file of Hole 0.7.2 and earlier, with servers and their passwords. Read once, never changed. |

## Opening the folder

`UserStore::open` ({src}`crates/hole/src/user_store.rs`) runs when the launch has become the session's one app and the log
is open, before Tauri starts. It takes the folder's lock, brings the folder to this release's layout with
`hole_common::layout::migrate`, and lets the lock go. The steps are in {src}`crates/hole/src/account_layout.rs`. Layout 1
makes `ui.json` from the theme and the note in `config.json`. When there is no such file, or it cannot be used (it is
not understood, is not a file, or belongs to another account), the step makes nothing and the account has the defaults.
A file that is there and was not used stays as it is. If there is no `ui.json` yet, the app names the file in a dialog at that start.

The folder is never brought to a layout by the bridge, and the bridge writes none of the files above. Each account's folder is therefore updated when that person next starts Hole.

## Storing a change

`UserStore::update` takes the folder's lock, reads `ui.json`, applies the one change and stores the result, so two apps of
one account do not undo each other's change. `UserStore::load` reads the file each time and answers the defaults when it
cannot. On Windows a read inside another app's save can answer that there is no file, so `load` believes that only from a
second read under the folder's lock. It can wait for the lock, and so is not for the main thread.

Nothing is stored when:

- the folder is below this release's layout, because its lock or its stamp could not be read or a step failed. A
  `ui.json` made now would take the name that the step still has to make, and the old theme would be lost;
- `ui.json` is there and cannot be read, or a newer release wrote it.

The answer is then a `NotSaved`. Unless a newer release wrote the file, it names the file and says whether the system denied access. `NotSaved::message` is
the text the dashboard shows. It holds no path. A `ui.json` that is not valid JSON is replaced by the next change.

On macOS the folder can belong to root, which Hole 0.7.2 and earlier could cause when started with `sudo`. The app then
shows a dialog at its start with the command that gives the folder back. The theme is kept, because nothing in the folder
was changed meanwhile.
