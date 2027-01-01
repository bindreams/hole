//! Windows: the guard of a table IP Helper allocates.

use std::ptr::{addr_of, null_mut};

use windows::Win32::Foundation::{ERROR_NOT_FOUND, ERROR_NOT_SUPPORTED, NO_ERROR, WIN32_ERROR};
use windows::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GetIpForwardTable2, GetIpInterfaceTable, GetIpPathTable, GetUnicastIpAddressTable,
    MIB_IPFORWARD_ROW2, MIB_IPFORWARD_TABLE2, MIB_IPINTERFACE_ROW, MIB_IPINTERFACE_TABLE, MIB_IPPATH_ROW,
    MIB_IPPATH_TABLE, MIB_UNICASTIPADDRESS_ROW, MIB_UNICASTIPADDRESS_TABLE,
};
use windows::Win32::Networking::WinSock::ADDRESS_FAMILY;

/// Whether IP Helper answers a read with `status` because there is nothing to read: no entry of the address family, or a
/// Windows that runs without that family.
pub(crate) fn is_nothing_there(status: WIN32_ERROR) -> bool {
    matches!(status, ERROR_NOT_FOUND | ERROR_NOT_SUPPORTED)
}

/// One of the system's tables, as it was when it was read.
pub(crate) struct MibTable<Table, Row> {
    table: *mut Table,
    first: *const Row,
    count: u32,
}

pub(crate) type ForwardTable = MibTable<MIB_IPFORWARD_TABLE2, MIB_IPFORWARD_ROW2>;
pub(crate) type InterfaceTable = MibTable<MIB_IPINTERFACE_TABLE, MIB_IPINTERFACE_ROW>;
pub(crate) type PathTable = MibTable<MIB_IPPATH_TABLE, MIB_IPPATH_ROW>;
pub(crate) type AddressTable = MibTable<MIB_UNICASTIPADDRESS_TABLE, MIB_UNICASTIPADDRESS_ROW>;

impl ForwardTable {
    /// The family's routes.
    pub(crate) fn read(family: ADDRESS_FAMILY) -> Result<Self, WIN32_ERROR> {
        // SAFETY: `GetIpForwardTable2` allocates the table, and `Table` is where its `NumEntries` rows start.
        unsafe {
            Self::new(
                |table| GetIpForwardTable2(family, table),
                |table| (addr_of!((*table).Table).cast(), (*table).NumEntries),
            )
        }
    }
}

impl InterfaceTable {
    /// The interfaces that have the family.
    pub(crate) fn read(family: ADDRESS_FAMILY) -> Result<Self, WIN32_ERROR> {
        // SAFETY: `GetIpInterfaceTable` allocates the table, and `Table` is where its `NumEntries` rows start.
        unsafe {
            Self::new(
                |table| GetIpInterfaceTable(family, table),
                |table| (addr_of!((*table).Table).cast(), (*table).NumEntries),
            )
        }
    }
}

impl PathTable {
    /// The family's path entries.
    pub(crate) fn read(family: ADDRESS_FAMILY) -> Result<Self, WIN32_ERROR> {
        // SAFETY: `GetIpPathTable` allocates the table, and `Table` is where its `NumEntries` rows start.
        unsafe {
            Self::new(
                |table| GetIpPathTable(family, table),
                |table| (addr_of!((*table).Table).cast(), (*table).NumEntries),
            )
        }
    }
}

impl AddressTable {
    /// The family's unicast addresses, on every interface.
    pub(crate) fn read(family: ADDRESS_FAMILY) -> Result<Self, WIN32_ERROR> {
        // SAFETY: `GetUnicastIpAddressTable` allocates the table, and `Table` is where its `NumEntries` rows start.
        unsafe {
            Self::new(
                |table| GetUnicastIpAddressTable(family, table),
                |table| (addr_of!((*table).Table).cast(), (*table).NumEntries),
            )
        }
    }
}

impl<Table, Row> MibTable<Table, Row> {
    /// # Safety
    ///
    /// On `NO_ERROR`, `get` has written a table that `FreeMibTable` takes. `rows` answers that table's first row and
    /// how many follow from there. They run past the one-element array the table's type declares, so the address is
    /// the field's, not that of a reference to the array.
    unsafe fn new(
        get: impl FnOnce(*mut *mut Table) -> WIN32_ERROR,
        rows: impl FnOnce(*const Table) -> (*const Row, u32),
    ) -> Result<Self, WIN32_ERROR> {
        let mut table = null_mut();
        let status = get(&mut table);
        if status != NO_ERROR {
            return Err(status);
        }
        let (first, count) = rows(table);
        Ok(Self { table, first, count })
    }

    pub(crate) fn rows(&self) -> &[Row] {
        // SAFETY: by `new`'s contract `count` rows start at `first`, and they live until `drop`.
        unsafe { std::slice::from_raw_parts(self.first, self.count as usize) }
    }
}

impl<Table, Row> Drop for MibTable<Table, Row> {
    fn drop(&mut self) {
        // SAFETY: by `new`'s contract, and the table is freed once.
        unsafe { FreeMibTable(self.table.cast()) };
    }
}
