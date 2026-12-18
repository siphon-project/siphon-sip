//! `/admin/registrations`: the bindings the registrar holds, per AoR, and
//! force-unregistering them: a whole AoR, one of its bindings
//! (`?contact=<uri>`), or every binding a digest credential registered, under
//! any AoR (`?auth_username=<u>&realm=<r>`).

use std::collections::HashMap;

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Json, Response};
use axum::routing::get;

use crate::registrar::Registrar;

use super::AdminState;

/// The registration routes, behind the admin layer's bearer gate like every
/// other mutating route.
pub(super) fn routes() -> axum::Router<AdminState> {
    axum::Router::new()
        .route(
            "/admin/registrations",
            get(registrations_handler).delete(credential_delete_handler),
        )
        .route(
            "/admin/registrations/{aor}",
            get(registration_detail_handler).delete(registration_delete_handler),
        )
}

/// `GET /admin/registrations` — list all active AoRs with their contacts.
async fn registrations_handler(State(state): State<AdminState>) -> impl IntoResponse {
    let all = state.registrar.all_contacts();
    let entries: Vec<serde_json::Value> = all
        .iter()
        .map(|(aor, contact)| contact_json(aor, contact, &state.registrar))
        .collect();
    Json(entries)
}

/// Serialize one registration binding.
///
/// Beyond the AoR and contact URI this carries what an operator actually needs
/// to answer "why can't I reach this subscriber": which transport and source the
/// REGISTER arrived on (a NAT'd contact whose URI host differs from its source
/// is the usual answer), which node accepted it in a multi-instance deployment,
/// and whether it is a fully-active binding or an IMS one still awaiting its SAR.
fn contact_json(
    aor: &str,
    contact: &crate::registrar::Contact,
    registrar: &Registrar,
) -> serde_json::Value {
    let source_addr = contact.source_addr.map(|addr| addr.to_string());
    // A contact URI whose host is not the address the REGISTER came from is
    // behind NAT — the single most useful derived flag on this table, and the
    // client should not have to re-derive it from two string fields.
    let nated = contact.source_addr.is_some_and(|source| {
        contact.uri.host != source.ip().to_string()
            || contact.uri.port.is_some_and(|port| port != source.port())
    });

    serde_json::json!({
        "aor": aor,
        "uri": contact.uri.to_string(),
        "q": contact.q,
        "expires_remaining": contact.remaining_seconds(),
        "expires_secs": contact.expires_secs,
        "transport": contact.source_transport.map(|transport| transport.label()),
        "source_addr": source_addr,
        "nated": nated,
        // RFC 5626 outbound / RFC 5627 GRUU — a UE with several bindings for one
        // AoR is distinguished by these, not by the contact URI.
        "instance_id": contact.sip_instance.as_deref(),
        "reg_id": contact.reg_id,
        // RFC 3327: a binding reached through a Path set is routed via those
        // proxies, so its presence changes how an MT request gets there.
        "path_depth": contact.path.len(),
        // IMS: saved but not yet confirmed by a Cx SAR.
        "pending": contact.pending,
        // Which siphon accepted the REGISTER, and whether that was this process.
        "node": contact.instance_id(),
        "is_local": registrar.is_local_contact(contact),
        "call_id": contact.call_id,
        "cseq": contact.cseq,
        // Who it authenticated as, and the digest credential it verified with.
        "auth_user": contact.auth_user(),
        "auth_username": contact.auth_username(),
        "auth_realm": contact.auth_realm(),
    })
}

/// `GET /admin/registrations/:aor` — detail for a single AoR.
async fn registration_detail_handler(
    State(state): State<AdminState>,
    Path(aor): Path<String>,
) -> impl IntoResponse {
    let contacts = state.registrar.lookup(&aor);
    if contacts.is_empty() {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({
                "error": "not found",
                "aor": aor,
            })),
        )
            .into_response();
    }

    let contact_list: Vec<serde_json::Value> = contacts
        .iter()
        .map(|contact| contact_json(&aor, contact, &state.registrar))
        .collect();

    (
        StatusCode::OK,
        Json(serde_json::json!({
            "aor": aor,
            "contacts": contact_list,
        })),
    )
        .into_response()
}

/// `DELETE /admin/registrations/:aor` — force-unregister all contacts for an
/// AoR, or with `?contact=<uri>` only the binding at that Contact URI (matched
/// as a de-REGISTER's `expires=0` matches it), leaving the AoR's other devices
/// registered.
async fn registration_delete_handler(
    State(state): State<AdminState>,
    Path(aor): Path<String>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let contact = match only_parameters(query, &["contact"]) {
        Ok(mut named) => named.remove("contact"),
        Err((parameter, problem)) => return bad_request(&parameter, problem),
    };
    if !state.registrar.is_registered(&aor) {
        return not_found(serde_json::json!({ "aor": aor }));
    }

    let Some(contact) = contact else {
        state.registrar.remove_all(&aor);
        return removed(serde_json::json!({ "aor": aor }));
    };
    if !state.registrar.remove_contact(&aor, &contact) {
        return not_found(serde_json::json!({ "aor": aor, "contact": contact }));
    }
    tracing::info!(aor = %aor, contact = %contact, "admin: binding removed");
    removed(serde_json::json!({ "aor": aor, "contact": contact }))
}

/// `DELETE /admin/registrations?auth_username=<u>[&realm=<r>]` — remove every
/// binding, under any AoR, registered with that digest username (verbatim, as
/// the device sent it), narrowed to one realm when `realm` is given. For
/// revoking one credential of several that register an AoR: that device goes,
/// the others stay. Each AoR changed announces it as a de-REGISTER would.
async fn credential_delete_handler(
    State(state): State<AdminState>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let mut named = match only_parameters(query, &["auth_username", "realm"]) {
        Ok(named) => named,
        Err((parameter, problem)) => return bad_request(&parameter, problem),
    };
    let Some(username) = named.remove("auth_username") else {
        return bad_request("auth_username", "is required");
    };
    let realm = named.remove("realm");

    let removed_bindings = state
        .registrar
        .remove_by_credential(&username, realm.as_deref());
    let target = serde_json::json!({ "auth_username": username, "realm": realm });
    if removed_bindings.is_empty() {
        return not_found(target);
    }
    tracing::info!(
        auth_username = %username,
        realm = realm.as_deref().unwrap_or(""),
        bindings = removed_bindings.len(),
        "admin: bindings of a credential removed"
    );
    let mut body = target;
    body["removed"] = serde_json::json!(removed_bindings);
    removed(body)
}

/// The query parameters, or the first that is not in `allowed` or is empty
/// with what is wrong with it (answered as a 400 naming it).
fn only_parameters(
    query: HashMap<String, String>,
    allowed: &[&str],
) -> Result<HashMap<String, String>, (String, &'static str)> {
    for (name, value) in &query {
        if !allowed.contains(&name.as_str()) {
            return Err((name.clone(), "is not a parameter of this request"));
        }
        if value.trim().is_empty() {
            return Err((name.clone(), "must not be empty"));
        }
    }
    Ok(query)
}

fn bad_request(parameter: &str, problem: &str) -> Response {
    (
        StatusCode::BAD_REQUEST,
        Json(serde_json::json!({
            "error": format!("query parameter `{parameter}` {problem}"),
            "parameter": parameter,
        })),
    )
        .into_response()
}

fn not_found(mut body: serde_json::Value) -> Response {
    body["error"] = serde_json::json!("not found");
    (StatusCode::NOT_FOUND, Json(body)).into_response()
}

fn removed(mut body: serde_json::Value) -> Response {
    body["status"] = serde_json::json!("removed");
    (StatusCode::OK, Json(body)).into_response()
}
