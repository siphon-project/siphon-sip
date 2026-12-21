//! The `session_modification` argument of the verbs that place or keep a leg
//! (`dial` and `route` targets, `originate`, `accept_refer`, `replace_peer`):
//! `"barred"` for a peer that fails the call on any in-dialog re-INVITE or
//! UPDATE, `"allowed"` to override a gateway group that bars it.

use crate::b2bua::session_modification::SessionModification;

/// Read `session_modification` off a verb's arguments or a target. `None` when
/// it is absent, which leaves the leg to its gateway group. Anything other than
/// `"allowed"` or `"barred"` is refused with the reason.
pub(crate) fn parse_session_modification(
    object: &serde_json::Map<String, serde_json::Value>,
) -> Result<Option<SessionModification>, String> {
    match object.get("session_modification") {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::String(name)) => SessionModification::named(name).map(Some),
        Some(other) => Err(format!(
            "session_modification must be \"allowed\" or \"barred\", not {other}"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn object(value: serde_json::Value) -> serde_json::Map<String, serde_json::Value> {
        value.as_object().cloned().expect("an object")
    }

    #[test]
    fn absent_leaves_the_leg_to_its_gateway_group() {
        assert_eq!(
            parse_session_modification(&object(serde_json::json!({}))),
            Ok(None)
        );
        assert_eq!(
            parse_session_modification(&object(serde_json::json!({"session_modification": null}))),
            Ok(None)
        );
    }

    #[test]
    fn both_settings_are_read() {
        assert_eq!(
            parse_session_modification(&object(
                serde_json::json!({"session_modification": "barred"})
            )),
            Ok(Some(SessionModification::Barred))
        );
        assert_eq!(
            parse_session_modification(&object(
                serde_json::json!({"session_modification": "allowed"})
            )),
            Ok(Some(SessionModification::Allowed))
        );
    }

    #[test]
    fn anything_else_is_refused_with_the_reason() {
        let error =
            parse_session_modification(&object(serde_json::json!({"session_modification": true})))
                .expect_err("refused");
        assert!(error.contains("\"allowed\" or \"barred\""), "{error}");
        let error =
            parse_session_modification(&object(serde_json::json!({"session_modification": "off"})))
                .expect_err("refused");
        assert!(error.contains("\"off\""), "{error}");
    }
}
