//! ex-ray's ECH modes, as its `ech` option names them.

use garter::OptionSegment;

/// When ex-ray uses ECH. `docs/how-it-works/ech-and-doh.md` defines the modes; `crates/ex-ray/echmode.go` is what reads
/// the option.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum EchMode {
    Disabled,
    Advertised,
    Required,
}

impl EchMode {
    /// The mode `word` names to ex-ray, which also reads the former words, or `None` where it refuses to start.
    pub(super) fn from_word(word: &str) -> Option<Self> {
        match word {
            "disabled" | "never" => Some(Self::Disabled),
            "advertised" | "auto" => Some(Self::Advertised),
            "required" | "always" => Some(Self::Required),
            _ => None,
        }
    }

    /// The mode ex-ray runs in with `segments`: the first `ech` decides, and ex-ray's default holds without one. `None`
    /// as for [`from_word`](Self::from_word).
    pub(super) fn of(segments: &[OptionSegment<'_>]) -> Option<Self> {
        segments
            .iter()
            .find(|s| s.key == "ech")
            .map_or(Some(Self::Advertised), |s| Self::from_word(super::ex_ray_flag_value(s)))
    }

    pub(super) fn word(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::Advertised => "advertised",
            Self::Required => "required",
        }
    }

    /// Whether ex-ray looks an ECH config up, given a resolver and a domain to ask about.
    pub(super) fn looks_up(self) -> bool {
        match self {
            Self::Disabled => false,
            Self::Advertised => true,
            Self::Required => true,
        }
    }

    /// Whether ex-ray refuses options that leave no ECH config to look up.
    pub(super) fn needs_a_lookup(self) -> bool {
        match self {
            Self::Disabled => false,
            Self::Advertised => false,
            Self::Required => true,
        }
    }
}

#[cfg(test)]
#[path = "ech_mode_tests.rs"]
mod ech_mode_tests;
