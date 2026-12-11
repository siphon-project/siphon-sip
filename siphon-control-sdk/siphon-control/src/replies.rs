//! Client replies turned into the Python values a verb resolves to.

use siphon_control_client::sip::{Dialing, Ringback};

/// The dict `dial` resolves to. The bridge fields are added only for a bridge
/// dial, so a connecting dial's dict keeps the four keys it always had.
pub(crate) fn dialing_to_json(dialing: &Dialing) -> serde_json::Value {
    let mut value = serde_json::json!({
        "channel": dialing.channel,
        "targets": dialing.targets,
        "strategy": dialing.strategy,
        "timeout": dialing.timeout_secs,
    });
    if let (Some(on_answer), Some(fields)) = (&dialing.on_answer, value.as_object_mut()) {
        fields.insert("on_answer".into(), serde_json::json!(on_answer));
        fields.insert("group_id".into(), serde_json::json!(dialing.group_id));
        fields.insert(
            "total_timeout".into(),
            serde_json::json!(dialing.total_timeout_secs),
        );
        let ringback = match &dialing.ringback {
            Some(Ringback::Default) => serde_json::json!(true),
            Some(Ringback::Silent) => serde_json::json!(false),
            Some(Ringback::Tone(tone)) => serde_json::json!(tone),
            None => serde_json::Value::Null,
        };
        fields.insert("ringback".into(), ringback);
        // Only when the server named one, so an older server's reply keeps the
        // keys it always had.
        if let Some(offer) = dialing.offer {
            fields.insert("offer".into(), serde_json::json!(offer.as_str()));
        }
        fields.insert("branches".into(), serde_json::json!(dialing.branches));
    }
    value
}
