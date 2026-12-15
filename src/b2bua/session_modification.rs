//! Whether siphon may modify the session on one leg's dialog: send its party a
//! re-INVITE or an UPDATE once the dialog is established.
//!
//! Some peers fail the call on any in-dialog session modification. A leg facing
//! one is `barred`: siphon sends it no re-INVITE or UPDATE (BYE, ACK and INFO
//! still go), runs no RFC 4028 session timer on it, answers an offer the other
//! party sends itself, and re-points the media of a transfer inside the engine.
//! Set per leg (`session_modification` on `dial` targets, `originate`,
//! `accept_refer`, `replace_peer`) or per gateway group
//! (`gateway.groups[].session_modification`), which covers the leg facing the
//! group whichever side placed the call.

use serde::Deserialize;

/// The refusal reason of a re-offer toward a barred leg, on the control plane
/// and in the error a script's `b2bua.reoffer()` raises.
pub const SESSION_MODIFICATION_BARRED: &str = "session_modification_barred";

/// Whether siphon may send a leg's party a re-INVITE or an UPDATE.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SessionModification {
    /// The default: siphon may modify the session.
    #[default]
    Allowed,
    /// The party fails the call on any in-dialog session modification.
    Barred,
}

impl SessionModification {
    /// The setting called `name`: `"allowed"` or `"barred"`. The error names
    /// both and what was given.
    pub fn named(name: &str) -> Result<Self, String> {
        match name {
            "allowed" => Ok(Self::Allowed),
            "barred" => Ok(Self::Barred),
            other => Err(format!(
                "session_modification must be \"allowed\" or \"barred\", not {other:?}"
            )),
        }
    }

    /// The setting's name, as [`named`](Self::named) reads it.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allowed => "allowed",
            Self::Barred => "barred",
        }
    }

    /// Whether it bars session modification.
    pub fn is_barred(self) -> bool {
        self == Self::Barred
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_setting_reads_back_by_its_own_name() {
        for setting in [SessionModification::Allowed, SessionModification::Barred] {
            assert_eq!(SessionModification::named(setting.as_str()), Ok(setting));
        }
    }

    #[test]
    fn an_unknown_name_is_refused_naming_both() {
        let error = SessionModification::named("off").expect_err("refused");
        assert!(error.contains("\"allowed\" or \"barred\""), "{error}");
        assert!(error.contains("\"off\""), "{error}");
    }

    #[test]
    fn allowed_is_the_default_and_only_barred_bars() {
        assert_eq!(SessionModification::default(), SessionModification::Allowed);
        assert!(SessionModification::Barred.is_barred());
        assert!(!SessionModification::Allowed.is_barred());
    }
}
