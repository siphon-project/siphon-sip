//! `instance` and `reg_id` on an `{aor}` target: ring one registered device of
//! the AoR, not all of them ([`crate::dispatcher::BindingSelector`]).

/// What a target object says about which binding of its `{aor}` to ring.
///
/// `instance` is the device's `+sip.instance` (RFC 5626 §4.1), in any quoting;
/// `reg_id` narrows it to one of that device's flows and needs `instance`.
/// Either is refused on a target that names no `aor`, since only a registered
/// AoR has bindings to choose between.
pub(super) fn parse_binding_selector(
    object: &serde_json::Map<String, serde_json::Value>,
) -> Result<Option<crate::dispatcher::BindingSelector>, String> {
    let instance = match object.get("instance") {
        None | Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::String(instance)) if !instance.trim().is_empty() => {
            Some(instance.as_str())
        }
        Some(other) => {
            return Err(format!(
                "'instance' must be a non-empty +sip.instance string, got {other}"
            ))
        }
    };
    let reg_id = match object.get("reg_id") {
        None | Some(serde_json::Value::Null) => None,
        Some(value) => Some(
            value
                .as_u64()
                .and_then(|reg_id| u32::try_from(reg_id).ok())
                .ok_or_else(|| format!("'reg_id' must be a non-negative integer, got {value}"))?,
        ),
    };
    if instance.is_none() && reg_id.is_none() {
        return Ok(None);
    }
    if !object.get("aor").is_some_and(serde_json::Value::is_string) {
        return Err(
            "'instance' and 'reg_id' select a binding of an {aor} target, and this target names \
             no aor"
                .to_string(),
        );
    }
    let Some(instance) = instance else {
        return Err("'reg_id' needs the 'instance' whose flow it names".to_string());
    };
    Ok(Some(crate::dispatcher::BindingSelector::new(
        instance, reg_id,
    )))
}
