//! The P-CSCF restoration custom operation of Npcf_PolicyAuthorization
//! (TS 29.514 clause 4.2.2.27, feature "PCSCF-Restoration-Enhancement").
//!
//! The P-CSCF asks the PCF to have the PDU session (PDN connection) of a UE it
//! can no longer reach restored: the PCF tells the SMF (TS 29.512 clause
//! 4.2.3.18), which has the UE re-establish it and so register again
//! (TS 23.380 clause 5). No application session is created.

use serde::Serialize;

use super::{NpcfClient, SbiError, TARGET_APIROOT_HEADER};

/// `PcscfRestorationRequestData` (TS 29.514 clause 5.6.2.36): the UE's address
/// (exactly one of the two) and what narrows it.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PcscfRestorationRequestData {
    /// `ueIpv4`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ue_ipv4: Option<String>,
    /// `ueIpv6`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ue_ipv6: Option<String>,
    /// `dnn`: the data network the UE's address belongs to.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dnn: Option<String>,
    /// `supi`, when the P-CSCF knows it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub supi: Option<String>,
    /// `ipDomain`, for a UE address that is not unique.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ip_domain: Option<String>,
}

/// What the PCF answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PcscfRestorationOutcome {
    /// 204: the PCF asks the SMF to restore the session.
    Requested,
    /// 500 with cause `PDU_SESSION_NOT_AVAILABLE`: the PCF holds no session for
    /// that UE address, so there is nothing to restore.
    NoSession,
}

impl NpcfClient {
    /// `POST {apiRoot}/npcf-policyauthorization/v1/app-sessions/pcscf-restoration`
    /// at `target` (else the configured PCF), through the SCP in indirect
    /// communication. Any other answer than the two of
    /// [`PcscfRestorationOutcome`] is an error.
    pub async fn pcscf_restoration(
        &self,
        target: Option<&str>,
        request: &PcscfRestorationRequestData,
    ) -> Result<PcscfRestorationOutcome, SbiError> {
        if request.ue_ipv4.is_some() == request.ue_ipv6.is_some() {
            return Err(SbiError::Transport(
                "pcscf_restoration: exactly one of ue_ipv4 and ue_ipv6 is required".to_string(),
            ));
        }
        let target_apiroot = target
            .map(|target| target.trim_end_matches('/'))
            .unwrap_or(&self.base_url);
        let (root, send_target_header) = match self.communication {
            crate::sbi::Communication::Direct => (target_apiroot, false),
            crate::sbi::Communication::Indirect => (self.base_url.as_str(), true),
        };
        let url = format!("{root}/npcf-policyauthorization/v1/app-sessions/pcscf-restoration");
        let mut builder = self.client.post(&url).json(request);
        if send_target_header {
            builder = builder.header(TARGET_APIROOT_HEADER, target_apiroot);
        }
        // Per UE, not per call: no capture binding.
        let request = builder
            .build()
            .map_err(|error| SbiError::Transport(error.to_string()))?;
        let response = crate::sbi::exchange::exchange(
            &self.client,
            request,
            crate::sbi::exchange::Capture::default(),
        )
        .await
        .map_err(|error| SbiError::Transport(error.to_string()))?;
        let status = response.status.as_u16();
        if status == 204 {
            return Ok(PcscfRestorationOutcome::Requested);
        }
        if status == 500 {
            let cause = serde_json::from_slice::<serde_json::Value>(&response.body)
                .ok()
                .and_then(|problem| problem.get("cause")?.as_str().map(String::from));
            if cause.as_deref() == Some("PDU_SESSION_NOT_AVAILABLE") {
                return Ok(PcscfRestorationOutcome::NoSession);
            }
        }
        Err(SbiError::HttpError(status))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn spawn_mock(router: axum::Router) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bound");
        let address = listener.local_addr().expect("an address");
        tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });
        format!("http://{address}")
    }

    const PATH: &str = "/npcf-policyauthorization/v1/app-sessions/pcscf-restoration";

    /// A PCF that records the body it got and answers `status` with `body`.
    fn pcf(
        status: u16,
        body: &'static str,
    ) -> (
        axum::Router,
        std::sync::Arc<std::sync::Mutex<Vec<serde_json::Value>>>,
    ) {
        use axum::routing::post;
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let recorded = std::sync::Arc::clone(&seen);
        let router = axum::Router::new().route(
            PATH,
            post(move |axum::Json(request): axum::Json<serde_json::Value>| {
                let recorded = std::sync::Arc::clone(&recorded);
                async move {
                    recorded.lock().expect("lock").push(request);
                    (
                        axum::http::StatusCode::from_u16(status).expect("a status"),
                        [("content-type", "application/problem+json")],
                        body,
                    )
                }
            }),
        );
        (router, seen)
    }

    fn ipv4_request() -> PcscfRestorationRequestData {
        PcscfRestorationRequestData {
            ue_ipv4: Some("198.51.100.7".to_string()),
            dnn: Some("ims".to_string()),
            supi: Some("imsi-001010000000007".to_string()),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn a_204_is_a_requested_restoration_and_the_body_is_the_specified_one() {
        let (router, seen) = pcf(204, "");
        let base = spawn_mock(router).await;
        let client = NpcfClient::new(&base, reqwest::Client::new());

        let outcome = client.pcscf_restoration(None, &ipv4_request()).await;

        assert_eq!(
            outcome.expect("answered"),
            PcscfRestorationOutcome::Requested
        );
        assert_eq!(
            seen.lock().expect("lock").as_slice(),
            [serde_json::json!({
                "ueIpv4": "198.51.100.7",
                "dnn": "ims",
                "supi": "imsi-001010000000007",
            })]
        );
    }

    #[tokio::test]
    async fn pdu_session_not_available_means_nothing_to_restore() {
        let (router, _seen) = pcf(500, r#"{"status":500,"cause":"PDU_SESSION_NOT_AVAILABLE"}"#);
        let base = spawn_mock(router).await;
        let client = NpcfClient::new(&base, reqwest::Client::new());

        let outcome = client.pcscf_restoration(None, &ipv4_request()).await;

        assert_eq!(
            outcome.expect("answered"),
            PcscfRestorationOutcome::NoSession
        );
    }

    #[tokio::test]
    async fn another_500_is_an_error() {
        let (router, _seen) = pcf(500, r#"{"status":500,"cause":"SYSTEM_FAILURE"}"#);
        let base = spawn_mock(router).await;
        let client = NpcfClient::new(&base, reqwest::Client::new());

        let outcome = client.pcscf_restoration(None, &ipv4_request()).await;

        assert!(
            matches!(outcome, Err(SbiError::HttpError(500))),
            "{outcome:?}"
        );
    }

    #[tokio::test]
    async fn the_target_is_the_pcf_asked() {
        let (router, seen) = pcf(204, "");
        let base = spawn_mock(router).await;
        let client = NpcfClient::new("http://127.0.0.1:9", reqwest::Client::new());

        let outcome = client.pcscf_restoration(Some(&base), &ipv4_request()).await;

        assert_eq!(
            outcome.expect("answered"),
            PcscfRestorationOutcome::Requested
        );
        assert_eq!(seen.lock().expect("lock").len(), 1);
    }

    #[tokio::test]
    async fn both_or_no_address_is_refused_before_sending() {
        let client = NpcfClient::new("http://127.0.0.1:9", reqwest::Client::new());
        let neither = PcscfRestorationRequestData::default();
        let both = PcscfRestorationRequestData {
            ue_ipv6: Some("2001:db8::7".to_string()),
            ..ipv4_request()
        };
        for request in [neither, both] {
            let outcome = client.pcscf_restoration(None, &request).await;
            assert!(
                matches!(outcome, Err(SbiError::Transport(_))),
                "{outcome:?}"
            );
        }
    }
}
