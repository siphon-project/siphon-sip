//! Whether siphon may send a party re-INVITE and UPDATE.

/// Whether siphon may modify the session of a leg: send its party a
/// re-INVITE or an UPDATE.
///
/// [`SessionModification::Barred`] is for a peer that fails the call on any
/// re-INVITE or UPDATE. siphon then runs no RFC 4028 session timer toward it,
/// answers the other party's re-offers itself, keeps a hold toward it on the
/// media engine, and moves a transfer target onto its engine call in place
/// rather than re-INVITEing it. A leg left unset takes the default of the
/// gateway group it faces (`gateway.groups[].session_modification`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SessionModification {
    /// re-INVITE and UPDATE may be sent (the server's default).
    Allowed,
    /// Neither is ever sent.
    Barred,
}

impl SessionModification {
    /// The wire value: `"allowed"` or `"barred"`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allowed => "allowed",
            Self::Barred => "barred",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_setting_has_its_wire_name() {
        assert_eq!(SessionModification::Allowed.as_str(), "allowed");
        assert_eq!(SessionModification::Barred.as_str(), "barred");
    }
}
