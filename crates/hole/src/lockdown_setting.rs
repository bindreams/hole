//! What the app knows of the Lockdown setting.

/// The Lockdown setting, as far as the bridge has told of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockdownSetting {
    /// The bridge has told it, and nothing since can have changed it.
    Told(bool),
    /// The bridge is asked to change it.
    Asked {
        /// What the bridge told before, if it is known. It holds if the change is not carried out.
        before: Option<bool>,
        /// What holds once the change is carried out. An Unblock that may have been carried out leaves open what comes of
        /// turning it on.
        after: Option<bool>,
    },
    /// The app knows of nothing that bears on it.
    Untold,
    /// What it is now is open: the bridge has told something, or a block was published or had to be assumed.
    Open,
}

/// What became of a change of Lockdown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChangeEnd {
    CarriedOut,
    /// It never reached the bridge, or the bridge refused it.
    NotCarriedOut,
    /// The bridge answered, and may have carried it out.
    Unclear,
    /// No answer came, and the bridge may have carried it out.
    Unanswered,
}

impl LockdownSetting {
    fn of(known: Option<bool>) -> Self {
        known.map_or(Self::Open, Self::Told)
    }

    /// The setting to show, `None` if it is not known. A change under way is not shown before it is carried out.
    pub fn shown(self) -> Option<bool> {
        match self {
            Self::Told(enabled) => Some(enabled),
            Self::Asked { before, .. } => before,
            Self::Untold => None,
            Self::Open => None,
        }
    }

    /// Whether there may be a block although the bridge last told of none. `is_newer_event`: since it did, something has
    /// happened that makes a block under Lockdown, or the bridge may be connecting for this app.
    pub fn may_bring_a_block(self, is_newer_event: bool) -> bool {
        match self {
            Self::Told(enabled) => enabled && is_newer_event,
            // Turning it off makes none.
            Self::Asked {
                before,
                after: Some(false),
            } => before != Some(false) && is_newer_event,
            Self::Asked { after: Some(true), .. } => true,
            Self::Asked { after: None, .. } => true,
            Self::Untold => is_newer_event,
            Self::Open => is_newer_event,
        }
    }

    /// Whether a change is under way that can still take effect.
    pub fn is_asked(self) -> bool {
        match self {
            Self::Told(_) => false,
            Self::Asked { .. } => true,
            Self::Untold => false,
            Self::Open => false,
        }
    }

    /// Once the bridge is asked to turn it to `enabled`.
    pub fn once_asked(self, enabled: bool) -> Self {
        Self::Asked {
            before: self.shown(),
            after: Some(enabled),
        }
    }

    /// Once a Status has told it. A change under way is still to come.
    pub fn once_told(self, enabled: bool) -> Self {
        match self {
            Self::Told(_) => Self::Told(enabled),
            Self::Asked { after, .. } => Self::Asked {
                before: Some(enabled),
                after,
            },
            Self::Untold => Self::Told(enabled),
            Self::Open => Self::Told(enabled),
        }
    }

    /// Once something bears on it that leaves open what it is now: the bridge has told of it, or there may be a block.
    pub fn once_told_before(self) -> Self {
        match self {
            Self::Told(_) => self,
            Self::Asked { .. } => self,
            Self::Untold => Self::Open,
            Self::Open => self,
        }
    }

    /// Once the bridge refuses this account, which it then tells nothing of a later change. A change under way is still to
    /// come to its end.
    pub fn once_refused(self) -> Self {
        match self {
            Self::Told(_) => Self::Open,
            Self::Asked { after, .. } => Self::Asked { before: None, after },
            Self::Untold => self,
            Self::Open => self,
        }
    }

    /// Once the change under way has come to its `end`. There is none any more if an Unblock has taken it back.
    pub fn once_changed(self, end: ChangeEnd) -> Self {
        let Self::Asked { before, after } = self else {
            return self;
        };
        match end {
            ChangeEnd::CarriedOut => Self::of(after),
            ChangeEnd::NotCarriedOut => Self::of(before),
            ChangeEnd::Unclear => Self::Open,
            ChangeEnd::Unanswered => Self::Open,
        }
    }

    /// Once an Unblock, which turns Lockdown off, has come to its `end`. It takes back a change that turns Lockdown on: the
    /// bridge refuses that one if the Unblock came first.
    pub fn once_unblocked(self, end: ChangeEnd) -> Self {
        match (end, self) {
            (ChangeEnd::NotCarriedOut, _) => self,
            (ChangeEnd::CarriedOut, Self::Told(_)) => Self::Told(false),
            (ChangeEnd::CarriedOut, Self::Untold) => Self::Told(false),
            (ChangeEnd::CarriedOut, Self::Open) => Self::Told(false),
            (ChangeEnd::CarriedOut, Self::Asked { after, .. }) => match after {
                Some(false) => Self::Told(false).once_asked(false),
                Some(true) | None => Self::Told(false),
            },
            (ChangeEnd::Unclear, _) => self.once_maybe_unblocked().once_told_before(),
            (ChangeEnd::Unanswered, _) => self.once_maybe_unblocked(),
        }
    }

    fn once_maybe_unblocked(self) -> Self {
        match self {
            Self::Told(_) => Self::Open,
            Self::Asked { after, .. } => Self::Asked {
                before: None,
                after: after.filter(|enabled| !enabled),
            },
            Self::Untold => Self::Untold,
            Self::Open => Self::Open,
        }
    }
}
