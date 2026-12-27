//! What a WebSocket bridge does to the call it attaches to: which party a
//! takeover takes, or whether the bot joins the call as a third participant
//! (both parties hear it) or whispers to one of them.
//!
//! The engine refuses a combination it cannot honour, and so does siphon,
//! before anything is sent: a controller or a script that asked for a whisper
//! without naming who hears it would otherwise learn it from a dial that never
//! happened. Which party is which is the engine's: the offerer is the call's
//! `from_tag` (the A leg), the answerer the `to_tag` leg.

pub use siphon_rtp_proto::{TakeoverParty, WsBridgeMode};

/// The party a takeover takes, or the mode a bot joins in. The default is a
/// takeover of the offerer, what an attach always did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WsBridgeShape {
    /// The party a takeover takes. `None` is the offerer.
    pub party: Option<TakeoverParty>,
    /// `Takeover` (the default), `Join` or `Whisper`.
    pub mode: Option<WsBridgeMode>,
    /// The only party that hears a whispering bot. Required by `Whisper`,
    /// refused with any other mode.
    pub whisper_to: Option<TakeoverParty>,
}

/// A combination the engine would refuse, refused here first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WsBridgeShapeRefusal {
    /// A whisper that names no party to hear it.
    WhisperToMissing,
    /// `whisper_to` with a mode other than a whisper.
    WhisperToUnexpected,
    /// `party` with a join or a whisper: a bot that joins takes no party.
    JoinParty,
}

impl WsBridgeShapeRefusal {
    /// The argument the refusal names.
    pub fn argument(self) -> &'static str {
        match self {
            Self::WhisperToMissing | Self::WhisperToUnexpected => "whisper_to",
            Self::JoinParty => "party",
        }
    }

    /// The engine's token for the same refusal, so a controller branches on
    /// one name whichever side refused.
    pub fn token(self) -> &'static str {
        match self {
            Self::WhisperToMissing => "ws-takeover-whisper-to-missing",
            Self::WhisperToUnexpected => "ws-takeover-whisper-to-unexpected",
            Self::JoinParty => "ws-takeover-join-party",
        }
    }
}

impl std::fmt::Display for WsBridgeShapeRefusal {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::WhisperToMissing => "a whisper needs whisper_to: the party that hears the bot",
            Self::WhisperToUnexpected => "whisper_to applies to a whisper only",
            Self::JoinParty => {
                "party applies to a takeover only; a bot that joins or whispers takes no party"
            }
        })
    }
}

/// Read a party's wire name: `offerer` or `answerer`.
pub fn parse_party(name: &str) -> Option<TakeoverParty> {
    match name {
        "offerer" => Some(TakeoverParty::Offerer),
        "answerer" => Some(TakeoverParty::Answerer),
        _ => None,
    }
}

/// A bridge mode by its wire name: `takeover`, `join` or `whisper`; `None`
/// for anything else, which a caller refuses rather than reading as the
/// default.
pub fn parse_mode(name: &str) -> Option<WsBridgeMode> {
    match name {
        "takeover" => Some(WsBridgeMode::Takeover),
        "join" => Some(WsBridgeMode::Join),
        "whisper" => Some(WsBridgeMode::Whisper),
        _ => None,
    }
}

/// The party a bridge event reports: on a takeover the engine's word, or the
/// offerer when an engine that predates `party` said nothing (it took the
/// offerer); on a join or a whisper whatever the engine said, which is none.
pub fn reported_party(
    party: Option<TakeoverParty>,
    mode: Option<WsBridgeMode>,
) -> Option<TakeoverParty> {
    match mode {
        None | Some(WsBridgeMode::Takeover) => Some(party.unwrap_or_default()),
        Some(WsBridgeMode::Join | WsBridgeMode::Whisper) => party,
    }
}

/// A party's wire name.
pub fn party_name(party: TakeoverParty) -> &'static str {
    match party {
        TakeoverParty::Offerer => "offerer",
        TakeoverParty::Answerer => "answerer",
    }
}

/// A mode's wire name.
pub fn mode_name(mode: WsBridgeMode) -> &'static str {
    match mode {
        WsBridgeMode::Takeover => "takeover",
        WsBridgeMode::Join => "join",
        WsBridgeMode::Whisper => "whisper",
    }
}

impl WsBridgeShape {
    /// The effective mode: a takeover when none was named.
    pub fn mode(&self) -> WsBridgeMode {
        self.mode.unwrap_or_default()
    }

    /// Whether the bot joins the call (a join or a whisper) rather than
    /// taking a party over.
    pub fn joins(&self) -> bool {
        self.mode() != WsBridgeMode::Takeover
    }

    /// Refuse a combination the engine would refuse.
    pub fn validate(&self) -> Result<(), WsBridgeShapeRefusal> {
        match (self.mode(), self.whisper_to, self.party) {
            (WsBridgeMode::Whisper, None, _) => Err(WsBridgeShapeRefusal::WhisperToMissing),
            (WsBridgeMode::Takeover | WsBridgeMode::Join, Some(_), _) => {
                Err(WsBridgeShapeRefusal::WhisperToUnexpected)
            }
            (WsBridgeMode::Join | WsBridgeMode::Whisper, _, Some(_)) => {
                Err(WsBridgeShapeRefusal::JoinParty)
            }
            _ => Ok(()),
        }
    }

    /// Whether the engine must list `ws_takeover_party`: only a takeover of
    /// the answerer, since an engine without it ignores the field and takes
    /// the offerer.
    pub fn needs_party_feature(&self) -> bool {
        self.party == Some(TakeoverParty::Answerer)
    }

    /// Whether the engine must list `ws_bridge_join`: a join or a whisper,
    /// which an engine without it would read as a takeover of the offerer.
    pub fn needs_join_feature(&self) -> bool {
        self.joins()
    }

    /// The mode as it goes on the wire: none for a takeover, so the frame of
    /// a plain takeover stays the one every engine reads.
    pub fn wire_mode(&self) -> Option<WsBridgeMode> {
        self.joins().then(|| self.mode())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shape(
        party: Option<TakeoverParty>,
        mode: Option<WsBridgeMode>,
        whisper_to: Option<TakeoverParty>,
    ) -> WsBridgeShape {
        WsBridgeShape {
            party,
            mode,
            whisper_to,
        }
    }

    #[test]
    fn the_default_is_a_takeover_of_the_offerer_needing_no_feature() {
        let default = WsBridgeShape::default();
        assert_eq!(default.mode(), WsBridgeMode::Takeover);
        assert!(!default.joins());
        assert_eq!(default.validate(), Ok(()));
        assert!(!default.needs_party_feature());
        assert!(!default.needs_join_feature());
        assert_eq!(default.wire_mode(), None);
    }

    #[test]
    fn only_an_answerer_takeover_needs_the_party_feature() {
        let offerer = shape(Some(TakeoverParty::Offerer), None, None);
        assert!(!offerer.needs_party_feature());
        assert_eq!(offerer.validate(), Ok(()));
        let answerer = shape(Some(TakeoverParty::Answerer), None, None);
        assert!(answerer.needs_party_feature());
        assert!(!answerer.needs_join_feature());
        assert_eq!(answerer.validate(), Ok(()));
    }

    #[test]
    fn a_join_and_a_whisper_need_the_join_feature_and_go_on_the_wire() {
        let join = shape(None, Some(WsBridgeMode::Join), None);
        assert_eq!(join.validate(), Ok(()));
        assert!(join.needs_join_feature());
        assert_eq!(join.wire_mode(), Some(WsBridgeMode::Join));
        let whisper = shape(
            None,
            Some(WsBridgeMode::Whisper),
            Some(TakeoverParty::Answerer),
        );
        assert_eq!(whisper.validate(), Ok(()));
        assert_eq!(whisper.wire_mode(), Some(WsBridgeMode::Whisper));
        // An explicit takeover goes on the wire as nothing.
        let takeover = shape(None, Some(WsBridgeMode::Takeover), None);
        assert_eq!(takeover.wire_mode(), None);
        assert!(!takeover.needs_join_feature());
    }

    #[test]
    fn what_the_engine_would_refuse_is_refused_with_its_token() {
        let missing = shape(None, Some(WsBridgeMode::Whisper), None).validate();
        assert_eq!(missing, Err(WsBridgeShapeRefusal::WhisperToMissing));
        let unexpected = [
            shape(None, None, Some(TakeoverParty::Offerer)),
            shape(None, Some(WsBridgeMode::Join), Some(TakeoverParty::Offerer)),
        ];
        for case in unexpected {
            assert_eq!(
                case.validate(),
                Err(WsBridgeShapeRefusal::WhisperToUnexpected)
            );
        }
        let party = [
            shape(Some(TakeoverParty::Offerer), Some(WsBridgeMode::Join), None),
            shape(
                Some(TakeoverParty::Answerer),
                Some(WsBridgeMode::Whisper),
                Some(TakeoverParty::Offerer),
            ),
        ];
        for case in party {
            assert_eq!(case.validate(), Err(WsBridgeShapeRefusal::JoinParty));
        }
        assert_eq!(
            WsBridgeShapeRefusal::WhisperToMissing.token(),
            "ws-takeover-whisper-to-missing"
        );
        assert_eq!(WsBridgeShapeRefusal::JoinParty.argument(), "party");
        assert_eq!(
            WsBridgeShapeRefusal::WhisperToUnexpected.argument(),
            "whisper_to"
        );
        assert!(WsBridgeShapeRefusal::JoinParty
            .to_string()
            .contains("takeover only"));
    }

    #[test]
    fn party_and_mode_names_round_trip() {
        for party in [TakeoverParty::Offerer, TakeoverParty::Answerer] {
            assert_eq!(parse_party(party_name(party)), Some(party));
        }
        assert_eq!(parse_party("caller"), None);
        assert_eq!(parse_party("Offerer"), None);
        assert_eq!(mode_name(WsBridgeMode::Takeover), "takeover");
        assert_eq!(mode_name(WsBridgeMode::Join), "join");
        assert_eq!(mode_name(WsBridgeMode::Whisper), "whisper");
        for mode in [
            WsBridgeMode::Takeover,
            WsBridgeMode::Join,
            WsBridgeMode::Whisper,
        ] {
            assert_eq!(parse_mode(mode_name(mode)), Some(mode));
        }
        assert_eq!(parse_mode("barge"), None);
        assert_eq!(reported_party(None, None), Some(TakeoverParty::Offerer));
        assert_eq!(
            reported_party(Some(TakeoverParty::Answerer), None),
            Some(TakeoverParty::Answerer)
        );
        assert_eq!(reported_party(None, Some(WsBridgeMode::Join)), None);
        assert_eq!(parse_mode("Join"), None);
    }
}
