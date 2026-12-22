use std::io;

use super::Scope;

/// One app per account: macOS gives an account one GUI session.
pub(super) fn current_scope() -> io::Result<Scope> {
    Ok(Scope::Account)
}
