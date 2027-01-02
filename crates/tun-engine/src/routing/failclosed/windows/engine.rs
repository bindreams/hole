//! A session with the firewall ([`Engine`]) and a transaction in it ([`Transaction`]), each ended by its drop.

use super::*;

/// A call that the firewall refused, and its code.
#[derive(Debug, Clone, Copy)]
pub(super) struct Refused {
    pub(super) call: &'static str,
    pub(super) code: u32,
}

impl From<Refused> for RoutingError {
    fn from(refused: Refused) -> Self {
        wfp_error(refused.code, refused.call)
    }
}

/// An open FWPM engine session. Not a dynamic one: Windows deletes what a dynamic session added when it ends, which would
/// reopen the leak mid-cutover. A cover outlives its session, and a crash.
pub(super) struct Engine(HANDLE);

// SAFETY: the handle has one owner, and FWPM engine handles are not thread-affine.
unsafe impl Send for Engine {}

impl Engine {
    /// Needs no elevation. A refusal means that the Base Filtering Engine could not be reached.
    #[allow(clippy::disallowed_methods)] // sanctioned FWPM call site
    pub(super) fn open() -> Result<Self, Refused> {
        let mut engine = HANDLE::default();
        // SAFETY: `engine` is a live local.
        match unsafe { FwpmEngineOpen0(PCWSTR::null(), RPC_C_AUTHN_WINNT, None, None, &mut engine) } {
            code if code == ERROR_SUCCESS.0 => Ok(Self(engine)),
            code => Err(Refused {
                call: "FwpmEngineOpen0",
                code,
            }),
        }
    }

    /// The handle, which is live for as long as `self`.
    pub(super) fn handle(&self) -> HANDLE {
        self.0
    }

    /// Begins a read-write transaction.
    #[allow(clippy::disallowed_methods)] // sanctioned FWPM call site
    pub(super) fn begin(&self) -> Result<Transaction<'_>, Refused> {
        // SAFETY: the handle is live.
        match unsafe { FwpmTransactionBegin0(self.0, 0) } {
            code if code == ERROR_SUCCESS.0 => Ok(Transaction(self)),
            code => Err(Refused {
                call: "FwpmTransactionBegin0",
                code,
            }),
        }
    }

    /// Ends the session and says with which code, which a drop discards.
    #[allow(clippy::disallowed_methods)] // sanctioned FWPM call site
    pub(super) fn close(self) -> u32 {
        let engine = std::mem::ManuallyDrop::new(self);
        // SAFETY: the handle is live, and nothing uses or closes it after this.
        unsafe { FwpmEngineClose0(engine.0) }
    }
}

impl Drop for Engine {
    #[allow(clippy::disallowed_methods)] // sanctioned FWPM call site
    fn drop(&mut self) {
        // SAFETY: the handle is live, and this is its last use.
        let _ = unsafe { FwpmEngineClose0(self.0) };
    }
}

/// An open transaction. Dropped without a [`commit`](Self::commit) that went through, it is aborted.
pub(super) struct Transaction<'a>(&'a Engine);

impl Transaction<'_> {
    #[allow(clippy::disallowed_methods)] // sanctioned FWPM call site
    pub(super) fn commit(self) -> Result<(), RoutingError> {
        // SAFETY: the handle is live and this transaction is open in it.
        wfp_check(unsafe { FwpmTransactionCommit0(self.0 .0) }, "FwpmTransactionCommit0")?;
        std::mem::forget(self);
        Ok(())
    }
}

impl Drop for Transaction<'_> {
    #[allow(clippy::disallowed_methods)] // sanctioned FWPM call site
    fn drop(&mut self) {
        // SAFETY: as for the commit.
        let _ = unsafe { FwpmTransactionAbort0(self.0 .0) };
    }
}
