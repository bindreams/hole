//! The I/O half of plugin-folder repair: [`survey`] reads the folder, [`apply`] runs a plan. Unix only: the folder's
//! soundness is its owner, its mode and its access list.
//!
//! Every file operation goes through [`util::dir::Dir`], one handle per step, so no name is acted on by path.

use std::ffi::OsStr;
use std::fs::{File, Metadata, Permissions};
use std::io::{self, Read};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;

use sha2::{Digest, Sha256};
use util::dir::{Dir, EntryKind, OpenFile, Refusal};

use super::layout_stamp::{self, StampState, STAMP_FILE_NAME};
use super::{decide_repair, Carried, EmbeddedPlugin, Found, PluginDirLayout, RepairOutcome, RepairPlan, Step, Survey};
use crate::access::access_to;
use crate::dir_ops::{self, judge, Judged};
use crate::unsafe_folders::{list_causes, Cause, UnsafeFolder};

/// The mode a plugin has in the folder, and the folder itself.
const MODE: u32 = 0o755;

/// The mode of the runtime folder.
const RUNTIME_MODE: u32 = 0o700;

/// galoshes's own folder in the runtime folder (`galoshes::embedded::runtime_dir`).
const GALOSHES_DIR: &str = "galoshes";

/// Makes the folder hold what `plugins` carry, as far as it can, and says how that went.
pub fn repair(layout: &PluginDirLayout, plugins: &[EmbeddedPlugin]) -> RepairOutcome {
    let carried: Vec<Carried<'_>> = plugins.iter().map(EmbeddedPlugin::carried).collect();
    let survey = match survey(layout, &carried) {
        Ok(survey) => survey,
        Err(e) => {
            return RepairOutcome::Degraded {
                notes: Vec::new(),
                failures: vec![format!("could not read the plugin folder: {e}")],
            }
        }
    };
    let plan = decide_repair(&survey, &carried);
    let mut failures = apply(&plan, layout, plugins);
    if failures.is_empty() && !plan.steps.is_empty() {
        // Read from the folder again: a step's success says it ran, not what the volume made of it.
        failures = match self::survey(layout, &carried) {
            Ok(Survey::UnsafeAbove(folder)) => return RepairOutcome::UnsafeAbove(folder),
            Ok(after) => left_to_do(&after, &carried),
            Err(e) => vec![format!("could not read the plugin folder after the repair: {e}")],
        };
    }
    RepairOutcome::of(&plan, failures)
}

/// The steps `after`, a survey taken once every step succeeded, still calls for.
fn left_to_do(after: &Survey, carried: &[Carried<'_>]) -> Vec<String> {
    decide_repair(after, carried)
        .steps
        .iter()
        .map(|step| format!("{}: still needed after the repair", describe(step)))
        .collect()
}

// Survey ==============================================================================================================

/// The plugin folder. A sound one comes with its open handle and metadata.
enum Kept {
    NoDir,
    Unsound,
    Sound { dir: Dir, meta: Metadata },
}

/// Whether the folder at `path` is there and is one of `owner`'s that no one else can change. Reads nothing in it.
///
/// One whose access list cannot be read is unsound: a rebuild takes the list off without reading it, and a folder that
/// still cannot be checked is refused. One that cannot be opened is an error and stays as it is: the cause may pass,
/// and what is in it may be a newer release's.
fn look(path: &Path, owner: (u32, u32)) -> io::Result<Kept> {
    let dir = match dir_ops::look(path, owner.0)? {
        Judged::Missing => return Ok(Kept::NoDir),
        Judged::Refused(causes) => {
            tracing::warn!(
                path = %path.display(),
                causes = list_causes(&causes),
                "others can change the plugin folder, or it cannot be checked"
            );
            return Ok(Kept::Unsound);
        }
        Judged::Passed(dir) => dir,
    };
    let meta = dir.file().metadata()?;
    let found = (meta.uid(), meta.gid());
    if found != owner {
        tracing::warn!(path = %path.display(), ?found, expected = ?owner, "the plugin folder has another owner");
        return Ok(Kept::Unsound);
    }
    Ok(Kept::Sound { dir, meta })
}

/// Whether others than root and `owner` can change `file`, the one called `name` in the plugin folder. An unreadable
/// access list counts.
fn others_can_change(file: &File, name: &str, owner: (u32, u32)) -> io::Result<bool> {
    let causes = access_to(file, owner.0)?.causes(owner.0);
    if causes.is_empty() {
        return Ok(false);
    }
    tracing::warn!(
        name,
        causes = list_causes(&causes),
        "others can change a file in the plugin folder, or it cannot be checked"
    );
    Ok(true)
}

/// The highest checked folder above the plugin folder that something is wrong with, or `None`. One that is missing is
/// made by the repair.
fn unsafe_above(layout: &PluginDirLayout) -> Option<UnsafeFolder> {
    let above: Vec<&Path> = layout
        .dir()
        .ancestors()
        .skip(1)
        .take_while(|folder| folder.starts_with(layout.checked_from()))
        .collect();
    above
        .into_iter()
        .rev()
        .find_map(|folder| match judge(folder, layout.owner().0) {
            Judged::Passed(_) => None,
            Judged::Missing => None,
            Judged::Refused(causes) => Some(UnsafeFolder {
                path: folder.to_path_buf(),
                causes,
            }),
        })
}

/// What a name in the plugin folder is opened as.
enum Opened {
    Missing,
    /// Something that is not a regular file.
    NotAFile,
    File(File),
}

/// Opens `name` in `dir` without following a link. A regular file that cannot be opened is an error.
fn open(dir: &Dir, name: &str) -> io::Result<Opened> {
    let name = OsStr::new(name);
    match dir.open_file(name, OpenFile::Read) {
        Ok(file) => Ok(Opened::File(file)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Opened::Missing),
        Err(e) if Refusal::from_error(&e).is_some() => Ok(Opened::NotAFile),
        // Some of what is no file (a socket) refuses the open itself.
        Err(e) => match dir.kind_of(name)? {
            None => Ok(Opened::Missing),
            Some(EntryKind::File) => Err(e),
            Some(EntryKind::Symlink | EntryKind::Directory | EntryKind::Other) => Ok(Opened::NotAFile),
        },
    }
}

/// Whether others could have written the stamp. One that is missing or not a file is [`layout_stamp::state`]'s to
/// judge.
fn others_can_change_stamp(dir: &Dir, owner: (u32, u32)) -> io::Result<bool> {
    match open(dir, STAMP_FILE_NAME)? {
        Opened::Missing => Ok(false),
        Opened::NotAFile => Ok(false),
        Opened::File(file) => others_can_change(&file, STAMP_FILE_NAME, owner),
    }
}

/// Reads the folder: whether those above are safe, whether it is there, whether it is one of the owner's that no one
/// else can change, what the stamp says and what each name holds. The stamp is read only if no one else could have
/// written it: from a folder that is sound, and a file that is.
fn survey(layout: &PluginDirLayout, carried: &[Carried<'_>]) -> io::Result<Survey> {
    if let Some(above) = unsafe_above(layout) {
        return Ok(Survey::UnsafeAbove(above));
    }
    let (dir, meta) = match look(layout.dir(), layout.owner())? {
        Kept::NoDir => return Ok(Survey::NoDir),
        Kept::Unsound => return Ok(Survey::UnsoundDir),
        Kept::Sound { dir, meta } => (dir, meta),
    };
    let mut others = Vec::new();
    let record = if others_can_change_stamp(&dir, layout.owner())? {
        others.push(STAMP_FILE_NAME.to_owned());
        StampState::Nothing
    } else {
        layout_stamp::state(layout.dir())
    };
    let mut entries = Vec::with_capacity(carried.len());
    for plugin in carried {
        entries.push((plugin.name.to_owned(), found(&dir, plugin, layout.owner())?));
    }
    for name in dir.reader()?.names()? {
        let name = name.to_string_lossy().into_owned();
        if !is_carried_name(&dir, &name, carried)? {
            others.push(name);
        }
    }
    others.sort();
    entries.extend(others.into_iter().map(|name| (name, Found::Unexpected)));
    Ok(Survey::SoundDir {
        record,
        mode_right: meta.mode() & 0o7777 == MODE,
        entries,
    })
}

/// Whether `name` is a carried plugin's or the stamp's, as the volume reads names: a case-insensitive volume lists
/// `Ex-Ray` for what is opened as `ex-ray`, and removing it would remove the plugin. A name that differs only in case
/// is the same entry when it is the same file, and a stray when it is not (a case-sensitive volume).
fn is_carried_name(dir: &Dir, name: &str, carried: &[Carried<'_>]) -> io::Result<bool> {
    for exact in carried.iter().map(|c| c.name).chain([STAMP_FILE_NAME]) {
        if name == exact {
            return Ok(true);
        }
        if !name.eq_ignore_ascii_case(exact) {
            continue;
        }
        let (listed, opened) = (dir.id_of(OsStr::new(name))?, dir.id_of(OsStr::new(exact))?);
        if listed.is_some() && listed == opened {
            return Ok(true);
        }
    }
    Ok(false)
}

/// What the carried plugin's name holds, opened without following a link and judged through the open handle.
fn found(dir: &Dir, plugin: &Carried<'_>, owner: (u32, u32)) -> io::Result<Found> {
    let mut file = match open(dir, plugin.name)? {
        Opened::Missing => return Ok(Found::Missing),
        Opened::NotAFile => return Ok(Found::Blocked),
        Opened::File(file) => file,
    };
    let others_can_change = others_can_change(&file, plugin.name, owner)?;
    let meta = file.metadata()?;
    let as_it_must_be =
        !others_can_change && (meta.uid(), meta.gid()) == owner && meta.mode() & 0o7777 == MODE && meta.nlink() == 1;
    if !as_it_must_be {
        return Ok(Found::Differs);
    }
    match plugin.sha256 {
        Some(want) if hash_of(&mut file)? == want => Ok(Found::Matches),
        Some(_) => Ok(Found::Differs),
        None => Ok(Found::Differs),
    }
}

fn hash_of(file: &mut impl Read) -> io::Result<[u8; 32]> {
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        match file.read(&mut buffer) {
            Ok(0) => return Ok(hasher.finalize().into()),
            Ok(n) => hasher.update(&buffer[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
}

fn split(dir: &Path) -> io::Result<(&Path, &OsStr)> {
    match (dir.parent(), dir.file_name()) {
        (Some(parent), Some(leaf)) => Ok((parent, leaf)),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the plugin folder has no parent",
        )),
    }
}

// Uninstall and runtime folder ========================================================================================

/// Removes `dir` and everything below it, whatever it holds and whatever a stamp in it says: uninstall removes
/// everything Hole installed and does not read the stamp. A link or file at `dir` is removed, never what a link points
/// at. `dir`'s parent must be `owner`'s.
pub fn remove_folder(dir: &Path, owner: (u32, u32)) -> io::Result<()> {
    let (parent, leaf) = split(dir)?;
    let parent = match Dir::open(parent, false, Some(owner)) {
        Ok(parent) => parent,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    parent.remove_tree(leaf)
}

/// The folder where a plugin that extracts itself puts what it extracts: `owner`'s, mode 0700, with no access list, and
/// empty, whatever was there: a plugin extracts itself again. A crash marker galoshes left in it is reported first, if
/// only `owner` can have written it.
pub fn make_runtime_dir(dir: &Path, owner: (u32, u32)) -> io::Result<()> {
    match judge(&dir.join(GALOSHES_DIR), owner.0) {
        Judged::Missing => {}
        Judged::Passed(galoshes) => match galoshes.reader().and_then(|reader| reader.names()) {
            Ok(names) => tombstone::sweep_in(&galoshes, names),
            Err(e) => tracing::warn!(
                error = &e as &dyn std::error::Error,
                "galoshes' runtime folder could not be listed; any crash marker in it is removed unread"
            ),
        },
        Judged::Refused(causes) => tracing::warn!(
            causes = %list_causes(&causes),
            "galoshes' runtime folder is not its owner's alone; any crash marker in it is removed unread"
        ),
    }
    rebuild_folder(dir, owner, RUNTIME_MODE).map(|_| ())
}

// Making a folder =====================================================================================================

/// A folder just made that is not known to be one only its owner can change.
#[derive(Debug, thiserror::Error)]
#[error("the folder was made, but {}", list_causes(.0))]
struct NotItsOwnersAlone(Vec<Cause>);

/// Makes the folder `leaf` in `parent`, `owner`'s with `mode` and no access list. `AlreadyExists` if the name is taken.
fn make_folder(parent: &Dir, leaf: &OsStr, owner: (u32, u32), mode: u32) -> io::Result<Dir> {
    let made = parent.create_dir(leaf, mode)?;
    dir_ops::hand_over(&made, owner, mode).map_err(|causes| io::Error::other(NotItsOwnersAlone(causes)))?;
    Ok(made)
}

/// The folder at `path`, made anew, `owner`'s with `mode`, whatever was at the name.
fn rebuild_folder(path: &Path, owner: (u32, u32), mode: u32) -> io::Result<Dir> {
    let (parent, leaf) = split(path)?;
    let parent = Dir::open(parent, true, Some(owner))?;
    parent.remove_tree(leaf)?;
    make_folder(&parent, leaf, owner, mode)
}

// Apply ===============================================================================================================

/// Runs the plan's steps in order and returns a line for each that failed: one failing step does not stop the next,
/// so a folder with one stubborn entry still gets its other plugin. The step that claims convergence is the exception.
pub fn apply(plan: &RepairPlan, layout: &PluginDirLayout, plugins: &[EmbeddedPlugin]) -> Vec<String> {
    let mut run = Run {
        layout,
        plugins,
        dir: None,
    };
    let mut failures = Vec::new();
    for step in &plan.steps {
        if step.claims_convergence() && !failures.is_empty() {
            failures.push(format!("{}: not done, an earlier step failed", describe(step)));
            continue;
        }
        if let Err(e) = run.step(step) {
            failures.push(format!("{}: {e}", describe(step)));
        }
    }
    if let Some(dir) = &run.dir {
        // Makes the renames and removals durable; a volume with no directory flush answers an error that is no
        // reason to fail the repair.
        if let Err(e) = dir.sync() {
            tracing::debug!(error = &e as &dyn std::error::Error, "plugin folder not flushed");
        }
    }
    failures
}

fn describe(step: &Step) -> String {
    match step {
        Step::CreateDir => "create the folder".to_owned(),
        Step::SecureDir => "set the folder's owner and mode".to_owned(),
        Step::RebuildDir => "rebuild the folder".to_owned(),
        Step::Write(name) => format!("write {name}"),
        Step::Remove(name) => format!("remove {name}"),
        Step::StoreRecord => "store the layout file".to_owned(),
    }
}

struct Run<'a> {
    layout: &'a PluginDirLayout,
    plugins: &'a [EmbeddedPlugin],
    /// The folder, opened by the step that made it or by the first step that needs it.
    dir: Option<Dir>,
}

impl Run<'_> {
    fn step(&mut self, step: &Step) -> io::Result<()> {
        match step {
            Step::CreateDir => {
                let (parent, leaf) = split(self.layout.dir())?;
                let parent = Dir::open(parent, true, Some(self.layout.owner()))?;
                self.dir = Some(make_folder(&parent, leaf, self.layout.owner(), MODE)?);
                Ok(())
            }
            Step::SecureDir => self.secure_dir(),
            Step::RebuildDir => {
                self.dir = None;
                self.dir = Some(rebuild_folder(self.layout.dir(), self.layout.owner(), MODE)?);
                Ok(())
            }
            Step::Write(name) => self.write(name),
            Step::Remove(name) => self.dir()?.remove_tree(OsStr::new(name)),
            Step::StoreRecord => layout_stamp::store(self.layout).map_err(io::Error::other),
        }
    }

    fn dir(&mut self) -> io::Result<&Dir> {
        if self.dir.is_none() {
            self.dir = Some(Dir::open(self.layout.dir(), false, Some(self.layout.owner()))?);
        }
        Ok(self.dir.as_ref().expect("just set"))
    }

    /// The folder as it is, handed to its owner with the mode it must have.
    fn secure_dir(&mut self) -> io::Result<()> {
        let owner = self.layout.owner();
        self.dir()?.secure(Some(owner), Some(MODE))
    }

    fn write(&mut self, name: &str) -> io::Result<()> {
        let plugin = self
            .plugins
            .iter()
            .find(|p| p.name == name)
            .ok_or_else(|| io::Error::other("a plan writes a plugin `hole` does not carry"))?;
        let owner = self.layout.owner();
        self.dir()?
            .stage(OsStr::new(name), plugin.bytes, Some(owner), |temp| {
                temp.set_permissions(Permissions::from_mode(MODE))
            })?
            .publish()
    }
}

#[cfg(test)]
#[path = "apply_tests.rs"]
mod apply_tests;
