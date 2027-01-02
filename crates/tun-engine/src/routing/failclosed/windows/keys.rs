//! The filter keys of both covers, and all that follows from which key it is ([`KeyKind`]): its lifetime, what an engage
//! does with it, what finding it proves, and its name.
//!
//! CROSS-VERSION CONTRACT: a release deletes persistent filters by the keys in its own source, and no others. So a key is
//! never removed or given to another filter.

use super::*;
use crate::link::{Entry, Family, MessageKind, Stage};

// Fixed Hole identifiers. Compiled in so recovery can delete by key with no
// persisted runtime state. Generated once; never reuse for anything else.
pub const PROVIDER_GUID: GUID = GUID::from_u128(0xa3f1c2d4_5b6e_47a8_9c0d_1e2f3a4b5c6d);
pub const SUBLAYER_GUID: GUID = GUID::from_u128(0xb4e2d3c5_6c7f_58b9_ad1e_2f3a4b5c6d7e);

/// The transient cover's keys. Releases older than the two for the resolver leave those behind, in the sublayer that the
/// standing cover shares, until a build that knows them deletes them
/// (docs/contributing/architecture/kill-switch.md#the-transient-cover).
pub const FILTER_GUIDS: [GUID; 12] = [
    GUID::from_u128(0xc5f3e4d6_7d80_69ca_be2f_3a4b5c6d7e8f), // loopback CONNECT V4
    GUID::from_u128(0xd6041507_8e91_7adb_cf30_4b5c6d7e8f90), // loopback CONNECT V6
    GUID::from_u128(0xe7152618_9fa2_8bec_d041_5c6d7e8f9001), // server V4
    GUID::from_u128(0xf8263729_a0b3_9cfd_e152_6d7e8f900112), // server V6
    GUID::from_u128(0x0937483a_b1c4_ad0e_f263_7e8f90011223), // block-all V4
    GUID::from_u128(0x1a48594b_c2d5_be1f_0374_8f9001122334), // block-all V6
    GUID::from_u128(0x9fc31d47_1c7d_662f_c0af_263264e68d4c), // loopback RECV_ACCEPT V4
    GUID::from_u128(0x64f1885c_8acb_79c4_fac2_cd84e29f45eb), // loopback RECV_ACCEPT V6
    GUID::from_u128(0x8827e6e8_461b_48a0_9e88_dc6371486cb0), // loopback-net CONNECT V4 (127.0.0.0/8)
    GUID::from_u128(0x07d38d29_4bbb_472f_aeb3_e9d71f8967d9), // loopback-net CONNECT V6 (::1/128)
    GUID::from_u128(0xa2a6419f_0dd6_4628_9578_0424bf1cc9b2), // resolver CONNECT V4
    GUID::from_u128(0xa020f996_e73f_488c_b1c9_5fce3ea0b1eb), // resolver CONNECT V6
];

/// The standing cover's keys that every release from 0.3.0 on has, beside the [`APPID_SLOTS`].
pub const LOCKDOWN_FILTER_GUIDS: [GUID; 12] = [
    GUID::from_u128(0x216a841b_f264_4047_8881_39f24b4d6dce), // loopback CONNECT V4
    GUID::from_u128(0x4d9cd0a2_c48f_40cf_8225_89ce3f8a1376), // loopback CONNECT V6
    GUID::from_u128(0x04216435_0209_4b16_95c4_41f7c26af397), // TUN V4
    GUID::from_u128(0x316261ca_7bd2_4949_a64b_08f6ddd66519), // TUN V6
    GUID::from_u128(0x38bea56b_116b_4df8_8cac_280ef661d248), // server V4
    GUID::from_u128(0xf733418b_a1c8_4365_85b5_d5ce8810b144), // server V6
    GUID::from_u128(0x4710d661_94cb_4fc7_ab52_f03f75774d3e), // block-all V4
    GUID::from_u128(0x20af67ac_58ec_41e6_a49d_6fd2ed55c184), // block-all V6
    GUID::from_u128(0xfcd09bee_0a6a_7bb7_de78_f59dcf653693), // loopback RECV_ACCEPT V4
    GUID::from_u128(0xda582b53_9a85_b667_c519_e80db74ab67e), // loopback RECV_ACCEPT V6
    GUID::from_u128(0x2f10387e_8f54_4f82_91ca_44aa862d945e), // loopback-net CONNECT V4 (127.0.0.0/8)
    GUID::from_u128(0xd766a20f_050a_4c40_8de3_33bf259b7e34), // loopback-net CONNECT V6 (::1/128)
];

/// Boot-time twin of the lockdown block-all pair (kill-switch-windows.md, "The boot window"). A build that never learned
/// a newer build's boot-time key finds it by enumeration instead (`provider_sweep`).
pub const LOCKDOWN_BOOTTIME_BLOCK_ALL_GUIDS: [GUID; 2] = [
    GUID::from_u128(0xba322087_a133_481c_86cc_0692ad222e2d), // block-all V4 (boot-time)
    GUID::from_u128(0x227bca1d_5415_4421_a5da_bf5babe1c556), // block-all V6 (boot-time)
];

/// The permits of multicast over loopback.
const LOOPBACK_GROUP_GUIDS: [GUID; 4] = [
    GUID::from_u128(0x05384119_6e03_48ce_b14d_ec5c16ab7cf0), // CONNECT V4
    GUID::from_u128(0xe811a9de_a95e_4642_bf13_2566b070d773), // CONNECT V6
    GUID::from_u128(0x36df8ae8_47f6_4448_9a36_570a8a8fa736), // packets V4
    GUID::from_u128(0xf39c2d10_5e0b_442e_a349_3002265d14d7), // packets V6
];

/// The two permits of each message of the link, at CONNECT and for its packets.
const fn link_guids(message: MessageKind) -> [GUID; 2] {
    match message {
        MessageKind::RouterSolicitation => [
            GUID::from_u128(0x3fe94af4_26e2_4581_8de6_6c3c242b300c),
            GUID::from_u128(0x33d22aa7_b959_4457_8666_250872d43fa3),
        ],
        MessageKind::NeighbourSolicitation => [
            GUID::from_u128(0x753c16cb_a834_486f_8b31_82db989cedfb),
            GUID::from_u128(0x6f9e5fe1_0d41_4da7_adff_9926f9a18ca5),
        ],
        MessageKind::NeighbourAdvertisement => [
            GUID::from_u128(0x845614c2_501a_4ef8_9e18_f0b2a30ea984),
            GUID::from_u128(0xdf489308_5d6a_4e24_8384_84d095b26b1c),
        ],
        MessageKind::ListenerReport => [
            GUID::from_u128(0x82ada48a_12a2_4424_8f33_4e55f177a051),
            GUID::from_u128(0x4a4ca059_564e_4dda_a4b9_fbd3bd5a6998),
        ],
        MessageKind::Dhcpv6 => [
            GUID::from_u128(0x4789d958_2280_45df_b7fe_5147ce77c545),
            GUID::from_u128(0x85502f56_a845_4c71_abab_240a9a3ce360),
        ],
        MessageKind::Dhcpv4 => [
            GUID::from_u128(0xb847074d_6e3a_4a5f_a44f_4f73388f2603),
            GUID::from_u128(0xed39c887_3512_479f_8402_ff9f9dc39d5f),
        ],
    }
}

/// A deterministic App-ID filter GUID per (binary index, layer), so a re-engage over an unswept cover is idempotent and
/// recovery can delete by key. Collision-free for the small binary counts used, asserted by
/// `all_swept_guids_are_mutually_distinct`.
pub(crate) const fn appid_filter_guid(index: usize, v6: bool) -> GUID {
    let base = 0xf611_568d_6af6_4127_8600_2d32_3950_0000u128;
    let salt = ((index as u128) << 8) | (v6 as u128);
    GUID::from_u128(base ^ salt)
}

/// The slots of [`appid_filter_guid`] that every sweep and every engage deletes, used or not. Every release from 0.3.0 on
/// deletes these four when it lifts the cover, so a filter with one of these keys goes even if an older release is
/// installed over the one that added it.
pub(crate) const APPID_SLOTS: usize = 4;

/// The slot whose filter names all of Hole's programs.
const PROGRAMS_SLOT: usize = 0;

/// The slot that holds the multicast block. Not 0 or 1: 0.6.0 and older add their own permits there without deleting
/// first, so the add would find the block and leave it in the permit's place.
const MULTICAST_BLOCK_SLOT: usize = APPID_SLOTS - 1;

/// The slots between these two. Older releases, which have a filter for each program, can have left one there.
const OLDER_PROGRAM_SLOTS: std::ops::Range<usize> = PROGRAMS_SLOT + 1..MULTICAST_BLOCK_SLOT;

/// Whether this platform's standing cover arms [`KeyLifetime::BootTime`] keys, and so whether an engage has a
/// [`super::super::boottime_witness`] to record.
pub(crate) const STANDING_COVER_ARMS_BOOT_TIME: bool = !LOCKDOWN_BOOTTIME_BLOCK_ALL_GUIDS.is_empty();

/// What the filter under a key does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyKind {
    /// Permits loopback connects by the flag.
    LoopbackFlag,
    /// Permits loopback connects by the address range.
    LoopbackNet,
    /// Permits the accept side of a loopback connect.
    LoopbackAccept,
    /// Permits the tunnel adapter, by a LUID that dies with it.
    Tun,
    /// Permits the server. One family has it, and an engage deletes both: a switch from a V4 server to a V6 one would
    /// leave the V4 permit standing for an address nothing dials.
    Server,
    BlockAll,
    /// The copy of [`Self::BlockAll`] that is in force from boot until BFE starts.
    BootTimeBlockAll,
    /// Permits Hole's own programs, by their paths.
    Programs,
    /// Permits one program, in this slot, and only in the cover of an older release.
    OlderProgram(usize),
    /// Blocks packets to multicast and broadcast addresses.
    MulticastBlock,
    /// Permits multicast over loopback, at one stage. No other loopback permit matches it.
    LoopbackGroup(Stage),
    /// Permits one message of the link at one stage.
    Link(MessageKind, Stage),
    Transient(TransientKind),
}

/// What the filter under a key of the transient cover does, as the same names of [`KeyKind`] say.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransientKind {
    LoopbackFlag,
    LoopbackNet,
    LoopbackAccept,
    Server,
    Resolver,
    BlockAll,
}

/// What an engage does, inside its transaction, with a filter that stands under the key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AtEngage {
    /// Nothing: the key fixes its content in every release, so an add that finds it is done. The floor is of this kind,
    /// because a refresh must never open the host.
    Keep,
    /// Deletes it before the add, which then must find the key empty. What stands may be another filter than the one this
    /// build adds: it holds a value of the last engage (an address, a LUID, a path), another release meant something else
    /// by it, or it is a boot-time filter spent by the boot it covered. Microsoft's pages disagree on whether BFE removes
    /// or disables such a one (kill-switch-windows.md, "What is measured, and what is not"); deleting it first is right
    /// for both.
    Replace,
    /// As [`Self::Replace`], and a refresh between engages ([`replaced_at_refresh`]) does it too: it knows all that the
    /// filter says, without the server or the tunnel of the next engage.
    ReplaceAndRefresh,
}

impl AtEngage {
    /// Whether the add that follows must find the key empty.
    pub(super) fn replaces(self) -> bool {
        match self {
            Self::Keep => false,
            Self::Replace => true,
            Self::ReplaceAndRefresh => true,
        }
    }

    fn is_refreshed(self) -> bool {
        match self {
            Self::Keep => false,
            Self::Replace => false,
            Self::ReplaceAndRefresh => true,
        }
    }
}

/// What a filter found under the key says about the cover.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Evidence {
    /// The cover, or a residue of it, stands.
    Cover,
    /// Nothing. It is a permit, and a release that does not know its key leaves it behind when it lifts the cover.
    Nothing,
}

/// All that follows from a [`KeyKind`].
struct KeyRules {
    /// What every diagnostic calls the key, without its family. With the binary gone an operator has only this to look
    /// the key up by.
    name: Cow<'static, str>,
    lifetime: FilterLifetime,
    at_engage: AtEngage,
    evidence: Evidence,
    role: KeyRole,
}

impl KeyKind {
    fn rules(self) -> KeyRules {
        use AtEngage::{Keep, Replace, ReplaceAndRefresh};
        use Evidence::{Cover, Nothing};
        use KeyRole::{BootTimeSibling, Plain};
        const PERSISTENT: FilterLifetime = FilterLifetime::PERSISTENT;
        const BOOT_TIME: FilterLifetime = FilterLifetime::BOOT_TIME;

        fn rules(
            name: impl Into<Cow<'static, str>>,
            lifetime: FilterLifetime,
            at_engage: AtEngage,
            evidence: Evidence,
            role: KeyRole,
        ) -> KeyRules {
            KeyRules {
                name: name.into(),
                lifetime,
                at_engage,
                evidence,
                role,
            }
        }
        match self {
            Self::LoopbackFlag => rules("lockdown loopback permit (flag)", PERSISTENT, Keep, Cover, Plain),
            Self::LoopbackNet => rules("lockdown loopback permit (range)", PERSISTENT, Keep, Cover, Plain),
            Self::LoopbackAccept => rules("lockdown loopback permit (accept)", PERSISTENT, Keep, Cover, Plain),
            Self::Tun => rules("TUN-LUID permit", PERSISTENT, Replace, Cover, Plain),
            Self::Server => rules("server-IP permit", PERSISTENT, Replace, Cover, Plain),
            // Added in one transaction with the twin of its family, and re-added by BFE at every boot, so its outcome in a
            // sweep is evidence about that twin.
            Self::BlockAll => rules("lockdown block-all", PERSISTENT, Keep, Cover, BootTimeSibling),
            // It vouches for nothing: its own empty answer is the thing in question.
            Self::BootTimeBlockAll => rules("lockdown boot-time block-all", BOOT_TIME, Replace, Cover, Plain),
            Self::Programs => rules("App-ID permit", PERSISTENT, ReplaceAndRefresh, Cover, Plain),
            Self::OlderProgram(slot) => rules(
                format!("App-ID permit slot {slot}"),
                PERSISTENT,
                ReplaceAndRefresh,
                Cover,
                Plain,
            ),
            Self::MulticastBlock => rules("lockdown multicast block", PERSISTENT, ReplaceAndRefresh, Cover, Plain),
            Self::LoopbackGroup(stage) => rules(
                format!("lockdown loopback multicast permit ({})", stage_name(stage)),
                PERSISTENT,
                ReplaceAndRefresh,
                Nothing,
                Plain,
            ),
            Self::Link(message, stage) => rules(
                format!("{} permit ({})", message_name(message), stage_name(stage)),
                PERSISTENT,
                ReplaceAndRefresh,
                Nothing,
                Plain,
            ),
            Self::Transient(kind) => match kind {
                TransientKind::LoopbackFlag => {
                    rules("transient loopback permit (flag)", PERSISTENT, Keep, Cover, Plain)
                }
                TransientKind::LoopbackNet => {
                    rules("transient loopback permit (range)", PERSISTENT, Keep, Cover, Plain)
                }
                TransientKind::LoopbackAccept => {
                    rules("transient loopback permit (accept)", PERSISTENT, Keep, Cover, Plain)
                }
                TransientKind::Server => rules("transient server-IP permit", PERSISTENT, Replace, Cover, Plain),
                TransientKind::Resolver => rules("transient resolver permit", PERSISTENT, Replace, Nothing, Plain),
                TransientKind::BlockAll => rules("transient block-all", PERSISTENT, Keep, Cover, Plain),
            },
        }
    }

    pub(crate) fn at_engage(self) -> AtEngage {
        self.rules().at_engage
    }
}

fn message_name(message: MessageKind) -> &'static str {
    match message {
        MessageKind::RouterSolicitation => "router solicitation",
        MessageKind::NeighbourSolicitation => "neighbour solicitation",
        MessageKind::NeighbourAdvertisement => "neighbour advertisement",
        MessageKind::ListenerReport => "multicast listener report",
        MessageKind::Dhcpv6 => "DHCPv6",
        MessageKind::Dhcpv4 => "DHCPv4",
    }
}

fn stage_name(stage: Stage) -> &'static str {
    match stage {
        Stage::Connect => "connect",
        Stage::Packet => "packets",
    }
}

/// One filter key of a cover.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Key {
    pub kind: KeyKind,
    pub family: Family,
}

impl Key {
    pub(crate) const fn new(kind: KeyKind, family: Family) -> Self {
        Self { kind, family }
    }

    /// The key of a filter that [`link::entries`](crate::link::entries) asks for.
    pub(crate) fn of_entry(entry: &Entry) -> Self {
        use crate::link::Condition;
        let kind = match entry.condition {
            Condition::LoopbackMulticast(_) => KeyKind::LoopbackGroup(Stage::Connect),
            Condition::LoopbackGroup => KeyKind::LoopbackGroup(Stage::Packet),
            Condition::Group => KeyKind::MulticastBlock,
            Condition::Message(message) => KeyKind::Link(message.kind, entry.stage),
        };
        Self::new(kind, entry.family)
    }

    pub(crate) fn guid(self) -> GUID {
        let v6 = match self.family {
            Family::V4 => false,
            Family::V6 => true,
        };
        let pair = |guids: &[GUID], first: usize| guids[first + usize::from(v6)];
        match self.kind {
            KeyKind::LoopbackFlag => pair(&LOCKDOWN_FILTER_GUIDS, 0),
            KeyKind::Tun => pair(&LOCKDOWN_FILTER_GUIDS, 2),
            KeyKind::Server => pair(&LOCKDOWN_FILTER_GUIDS, 4),
            KeyKind::BlockAll => pair(&LOCKDOWN_FILTER_GUIDS, 6),
            KeyKind::LoopbackAccept => pair(&LOCKDOWN_FILTER_GUIDS, 8),
            KeyKind::LoopbackNet => pair(&LOCKDOWN_FILTER_GUIDS, 10),
            KeyKind::BootTimeBlockAll => pair(&LOCKDOWN_BOOTTIME_BLOCK_ALL_GUIDS, 0),
            KeyKind::Programs => appid_filter_guid(PROGRAMS_SLOT, v6),
            KeyKind::OlderProgram(slot) => appid_filter_guid(slot, v6),
            KeyKind::MulticastBlock => appid_filter_guid(MULTICAST_BLOCK_SLOT, v6),
            KeyKind::LoopbackGroup(Stage::Connect) => pair(&LOOPBACK_GROUP_GUIDS, 0),
            KeyKind::LoopbackGroup(Stage::Packet) => pair(&LOOPBACK_GROUP_GUIDS, 2),
            KeyKind::Link(message, stage) => {
                let [connect, packet] = link_guids(message);
                match stage {
                    Stage::Connect => connect,
                    Stage::Packet => packet,
                }
            }
            KeyKind::Transient(kind) => match kind {
                TransientKind::LoopbackFlag => pair(&FILTER_GUIDS, 0),
                TransientKind::Server => pair(&FILTER_GUIDS, 2),
                TransientKind::BlockAll => pair(&FILTER_GUIDS, 4),
                TransientKind::LoopbackAccept => pair(&FILTER_GUIDS, 6),
                TransientKind::LoopbackNet => pair(&FILTER_GUIDS, 8),
                TransientKind::Resolver => pair(&FILTER_GUIDS, 10),
            },
        }
    }

    /// What every diagnostic calls the key. No two keys share one: a failing pre-delete aborts the engage with this alone,
    /// and a V6-only failure has ordinary causes that a V4 one does not.
    pub(crate) fn label(self) -> String {
        let family = match self.family {
            Family::V4 => "V4",
            Family::V6 => "V6",
        };
        format!("{} {family}", self.kind.rules().name)
    }

    pub(crate) fn lifetime(self) -> FilterLifetime {
        self.kind.rules().lifetime
    }

    pub(crate) fn role(self) -> KeyRole {
        self.kind.rules().role
    }

    /// Whether a filter found under this key proves that its cover stands.
    pub(crate) fn proves_the_cover(self) -> bool {
        match self.kind.rules().evidence {
            Evidence::Cover => true,
            Evidence::Nothing => false,
        }
    }
}

/// Every key of the standing cover that a full sweep deletes, in the order it deletes them. A boot-time key another build
/// installed is not here; `provider_sweep` deletes it by enumeration.
pub(crate) fn lockdown_keys() -> Vec<Key> {
    let kinds = [
        KeyKind::LoopbackFlag,
        KeyKind::Tun,
        KeyKind::Server,
        KeyKind::BlockAll,
        KeyKind::LoopbackAccept,
        KeyKind::LoopbackNet,
        KeyKind::BootTimeBlockAll,
        KeyKind::Programs,
    ];
    let mut keys = both_families(kinds.into_iter().chain(OLDER_PROGRAM_SLOTS.map(KeyKind::OlderProgram)));
    let entries = Family::ALL.into_iter().flat_map(crate::link::entries);
    keys.extend(entries.map(|entry| Key::of_entry(&entry)));
    in_sweep_order(keys)
}

/// [`lockdown_keys`] of the transient cover.
pub(crate) fn transient_keys() -> Vec<Key> {
    in_sweep_order(both_families([
        KeyKind::Transient(TransientKind::LoopbackFlag),
        KeyKind::Transient(TransientKind::Server),
        KeyKind::Transient(TransientKind::BlockAll),
        KeyKind::Transient(TransientKind::LoopbackAccept),
        KeyKind::Transient(TransientKind::LoopbackNet),
        KeyKind::Transient(TransientKind::Resolver),
    ]))
}

fn both_families(kinds: impl IntoIterator<Item = KeyKind>) -> Vec<Key> {
    let pair = |kind| Family::ALL.map(|family| Key::new(kind, family));
    kinds.into_iter().flat_map(pair).collect()
}

/// What proves the cover goes first. A sweep that is cut off then leaves either a cover that the next start finds, with
/// the permits of the link still in it, or permits alone.
fn in_sweep_order(mut keys: Vec<Key>) -> Vec<Key> {
    keys.sort_by_key(|key| !key.proves_the_cover());
    keys
}

/// What an engage deletes inside its transaction before it adds anything. The deletes and the adds are one atomic unit, so
/// no gap opens, and a refused delete makes the cover stricter or stops the engage ([`StaleKeyPolicy`]).
pub(crate) fn replaced_at_engage(keys: Vec<Key>) -> Vec<Key> {
    keys.into_iter().filter(|key| key.kind.at_engage().replaces()).collect()
}

/// What a refresh of a cover that stands ([`super::admit_own_traffic`]) deletes in the same way, in the families it
/// refreshes.
pub(crate) fn replaced_at_refresh(families: &[Family]) -> Vec<Key> {
    let mut keys = lockdown_keys();
    keys.retain(|key| key.kind.at_engage().is_refreshed() && families.contains(&key.family));
    keys
}
