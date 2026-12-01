//! The Contact entries of a REGISTER, parsed before anything is stored.
//!
//! A Contact the registrar cannot parse refuses the whole request (RFC 3261
//! §10.3 step 6, §21.4.1) rather than being skipped: skipping it left a
//! REGISTER answered `200` with `Expires: 0` that bound nothing.

use crate::sip::headers::nameaddr::NameAddr;

/// A Contact header line that did not parse, and why.
#[derive(Debug)]
pub(super) struct BadContact {
    pub(super) raw: String,
    pub(super) error: String,
}

impl BadContact {
    /// A REGISTER refused for it: logged and counted as
    /// `registrar_refusals_total{reason="bad_contact"}`.
    pub(super) fn refuse(&self, aor: &str) {
        self.log(aor, "rejecting REGISTER");
        if let Some(metrics) = crate::metrics::try_metrics() {
            let refusals = &metrics.registrar_refusals_total;
            refusals.with_label_values(&["bad_contact"]).inc();
        }
    }

    /// Log the refusal at warn, naming the AoR and the line.
    pub(super) fn log(&self, aor: &str, what: &str) {
        tracing::warn!(
            aor = %aor.escape_debug(),
            contact = %self.raw.escape_debug(),
            error = %self.error,
            "{what}: unparsable Contact"
        );
    }
}

/// Every Contact entry across `contact_values`, in order, or the first line
/// that does not parse.
pub(super) fn parse_all(contact_values: &[String]) -> Result<Vec<NameAddr>, BadContact> {
    let mut parsed = Vec::new();
    for raw in contact_values {
        match NameAddr::parse_multi(raw) {
            Ok(entries) => parsed.extend(entries),
            Err(error) => {
                return Err(BadContact {
                    raw: raw.clone(),
                    error,
                })
            }
        }
    }
    Ok(parsed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_entry_across_lines_parses_in_order() {
        let lines = vec![
            "<sip:a@192.0.2.1>, <sip:b@192.0.2.2>".to_string(),
            "<sip:c@192.0.2.3>;expires=60".to_string(),
        ];
        let parsed = parse_all(&lines).unwrap();
        let hosts: Vec<&str> = parsed.iter().map(|entry| entry.uri.host.as_str()).collect();
        assert_eq!(hosts, ["192.0.2.1", "192.0.2.2", "192.0.2.3"]);
    }

    #[test]
    fn the_first_line_that_does_not_parse_is_named() {
        let lines = vec![
            "<sip:a@192.0.2.1>".to_string(),
            "<sip:b@192.0.2.2".to_string(),
        ];
        let bad = parse_all(&lines).unwrap_err();
        assert_eq!(bad.raw, "<sip:b@192.0.2.2");
        assert!(!bad.error.is_empty());
    }
}
