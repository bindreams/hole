//! Where galoshes unpacks the ex-ray it carries: [`FILE`] in [`FOLDER`] in its runtime folder. galoshes puts it there, and
//! the bridge looks for it there.

pub const FOLDER: &str = "galoshes";
/// With no extension, on Windows too.
pub const FILE: &str = "ex-ray";
