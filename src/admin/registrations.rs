//! `/admin/registrations`: the bindings the registrar holds, per AoR, and
//! force-unregistering them.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Json};
use axum::routing::get;

use crate::registrar::Registrar;

use super::AdminState;

/// The registration routes, behind the admin layer's bearer gate like every
/// other mutating route.
pub(super) fn routes() -> axum::Router<AdminState> {
    axum::Router::new()
        .route("/admin/registrations", get(registrations_handler))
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

/// `DELETE /admin/registrations/:aor` — force-unregister all contacts for an AoR.
async fn registration_delete_handler(
    State(state): State<AdminState>,
    Path(aor): Path<String>,
) -> impl IntoResponse {
    if !state.registrar.is_registered(&aor) {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({
                "error": "not found",
                "aor": aor,
            })),
        );
    }

    state.registrar.remove_all(&aor);

    (
        StatusCode::OK,
        Json(serde_json::json!({
            "status": "removed",
            "aor": aor,
        })),
    )
}
