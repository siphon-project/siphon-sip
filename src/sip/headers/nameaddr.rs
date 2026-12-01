//! Typed Name-Addr header for From, To, and Contact per RFC 3261 §20.10, §20.20, §20.39.
//!
//! Wire formats:
//! - `"Alice" <sip:alice@example.com>;tag=1928301774`
//! - `sip:bob@biloxi.com`
//! - `<sip:carol@chicago.com>;q=0.7;expires=3600`

use std::fmt;

use crate::sip::parser::parse_uri_standalone;
use crate::sip::uri::SipUri;

/// A parsed From, To, or Contact header value.
#[derive(Debug, Clone, PartialEq)]
pub struct NameAddr {
    /// Display name (the quoted part before angle brackets). May be empty.
    pub display_name: Option<String>,
    /// The SIP URI.
    pub uri: SipUri,
    /// `tag` parameter (From/To).
    pub tag: Option<String>,
    /// `q` parameter (Contact). Quality value 0.0–1.0.
    pub q: Option<f32>,
    /// `expires` parameter (Contact). Seconds.
    pub expires: Option<u32>,
    /// Additional header-level parameters we don't specifically parse.
    pub other_params: Vec<(String, Option<String>)>,
}

impl NameAddr {
    /// Parse a single From/To/Contact value.
    ///
    /// Handles both `"Display" <uri>;params` and bare `uri;params` forms.
    pub fn parse(input: &str) -> Result<Self, String> {
        let input = input.trim();

        let open_bracket = find_outside_quotes(input, '<');
        let bracketed = open_bracket.is_some();
        let (display_name, uri_str, params_str) = if let Some(lt_pos) = open_bracket {
            // Angle-bracket form: optional display name before '<'
            let display = input[..lt_pos].trim();
            let display_name = if display.is_empty() {
                None
            } else {
                // Strip surrounding quotes if present
                Some(strip_quotes(display).to_string())
            };

            // Search for the closing '>' AFTER the '<'. Searching from offset 0
            // would find a '>' that precedes the '<' (e.g. inside a quoted display
            // name, or a malicious `From: ><sip:a@b>`), giving a reversed range
            // that panics the slice below. (Live-confirmed unauthenticated DoS.)
            let gt_pos = input[lt_pos + 1..]
                .find('>')
                .map(|offset| lt_pos + 1 + offset)
                .ok_or_else(|| format!("NameAddr missing '>': {input}"))?;
            let uri_str = &input[lt_pos + 1..gt_pos];
            let params_str = input[gt_pos + 1..].trim();
            (display_name, uri_str, params_str)
        } else {
            // Bare URI form: sip:user@host;tag=xxx
            // URI params use ';' and header params also use ';' — we need to separate them.
            // The trick: URI params are part of the URI (before any header-level params like tag/q/expires).
            // For bare URIs, tag/q/expires are header params, not URI params.
            // We parse the entire thing as a URI first, then pull out header params from the URI params.
            (None, input, "")
        };

        // Parse the URI
        let uri = parse_uri_standalone(uri_str)
            .map_err(|error| format!("NameAddr bad URI '{uri_str}': {error}"))?;

        // Parse header-level parameters
        let mut tag = None;
        let mut q = None;
        let mut expires = None;
        let mut other_params = Vec::new();

        // If we had angle brackets, params_str contains header params.
        // If bare URI, we need to check if the URI's own params contain tag/q/expires
        // and pull them out as header params.
        // Only the bare form: inside `<...>` a `;expires=` is the URI's own
        // parameter (RFC 3261 §20.10), not the Contact's expiration.
        if !bracketed {
            // Bare URI form — move tag/q/expires from URI params to header params
            let mut uri_clean = uri.clone();
            let mut kept_params = Vec::new();
            for (name, value) in &uri.params {
                match name.to_lowercase().as_str() {
                    "tag" => tag = value.clone(),
                    "q" => {
                        q = value.as_ref().and_then(|v| v.parse::<f32>().ok());
                    }
                    "expires" => {
                        expires = value.as_ref().and_then(|v| v.parse::<u32>().ok());
                    }
                    _ => kept_params.push((name.clone(), value.clone())),
                }
            }
            uri_clean.params = kept_params;
            return Ok(NameAddr {
                display_name: None,
                uri: uri_clean,
                tag,
                q,
                expires,
                other_params,
            });
        }

        // Parse semicolon-separated params from params_str
        for param in split_params(params_str).filter(|s| !s.trim().is_empty()) {
            let (name, value) = match param.split_once('=') {
                Some((n, v)) => (n.trim().to_lowercase(), Some(v.trim().to_string())),
                None => (param.trim().to_lowercase(), None),
            };
            match name.as_str() {
                "tag" => tag = value,
                "q" => {
                    q = value.as_ref().and_then(|v| v.parse::<f32>().ok());
                }
                "expires" => {
                    expires = value.as_ref().and_then(|v| v.parse::<u32>().ok());
                }
                _ => other_params.push((name, value)),
            }
        }

        Ok(NameAddr {
            display_name,
            uri,
            tag,
            q,
            expires,
            other_params,
        })
    }

    /// Parse a header value that may contain multiple comma-separated name-addr values.
    /// Used for Contact headers that list multiple bindings.
    pub fn parse_multi(input: &str) -> Result<Vec<NameAddr>, String> {
        // Handle wildcard Contact: *
        if input.trim() == "*" {
            return Ok(Vec::new());
        }

        let mut result = Vec::new();
        for part in split_comma_respecting_angles(input) {
            result.push(NameAddr::parse(part)?);
        }
        Ok(result)
    }
}

impl fmt::Display for NameAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(ref display_name) = self.display_name {
            write!(f, "\"{display_name}\" ")?;
        }
        write!(f, "<{}>", self.uri)?;
        if let Some(ref tag) = self.tag {
            write!(f, ";tag={tag}")?;
        }
        if let Some(q) = self.q {
            write!(f, ";q={q}")?;
        }
        if let Some(expires) = self.expires {
            write!(f, ";expires={expires}")?;
        }
        for (name, value) in &self.other_params {
            match value {
                Some(v) => write!(f, ";{name}={v}")?,
                None => write!(f, ";{name}")?,
            }
        }
        Ok(())
    }
}

/// Strip surrounding double-quotes from a string.
fn strip_quotes(s: &str) -> &str {
    let s = s.trim();
    s.strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(s)
}

/// How a REGISTER's Contact header field values use the `*` wildcard.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContactWildcard {
    /// No `*` entry: the Contacts are ordinary bindings.
    Absent,
    /// `*` is the only Contact entry and `Expires` is zero: remove every binding.
    RemoveAll,
    /// `*` together with another Contact entry, or with an `Expires` that is
    /// absent or not zero.
    Invalid,
}

/// Classify a REGISTER's Contacts per RFC 3261 §10.3 step 6.
///
/// `contact_values` holds every Contact header line; each line may carry
/// several comma-separated entries, and all of them count. `expires` is the
/// request's `Expires` header. A wildcard is valid only as the sole entry with
/// `Expires: 0`; anything else "MUST return a 400" and skip the remaining steps.
pub fn contact_wildcard<S: AsRef<str>>(
    contact_values: &[S],
    expires: Option<&str>,
) -> ContactWildcard {
    let mut entries = 0usize;
    let mut wildcard = false;
    for value in contact_values {
        for entry in split_comma_respecting_angles(value.as_ref()) {
            entries += 1;
            wildcard |= entry == "*";
        }
    }
    if !wildcard {
        ContactWildcard::Absent
    } else if entries == 1 && expires.and_then(|value| value.trim().parse::<u32>().ok()) == Some(0)
    {
        ContactWildcard::RemoveAll
    } else {
        ContactWildcard::Invalid
    }
}

/// Split header parameters on every `;` outside a quoted string, so a quoted
/// value that holds one (`note="x;expires=0"`) stays one parameter.
pub(crate) fn split_params(input: &str) -> impl Iterator<Item = &str> {
    let mut in_quotes = false;
    let mut escaped = false;
    let mut start = 0;
    let mut cuts = Vec::new();
    for (index, c) in input.char_indices() {
        if in_quotes {
            match (escaped, c) {
                (true, _) => escaped = false,
                (false, '\\') => escaped = true,
                (false, '"') => in_quotes = false,
                _ => {}
            }
        } else if c == '"' {
            in_quotes = true;
        } else if c == ';' {
            cuts.push(&input[start..index]);
            start = index + 1;
        }
    }
    cuts.push(&input[start..]);
    cuts.into_iter()
}

/// One Contact-style entry cut into the text of its URI and the text of its
/// header parameters, with no interpretation of either: `<uri>;params` (a
/// display name before the `<` may hold anything, quoted), or, bare, the
/// addr-spec up to the first `;` with every parameter after it the header's
/// (RFC 3261 §20.10). `None` when a `<` has no `>`.
pub(crate) fn split_entry(entry: &str) -> Option<(&str, &str)> {
    let entry = entry.trim();
    match find_outside_quotes(entry, '<') {
        Some(open) => {
            let close = open + 1 + entry[open + 1..].find('>')?;
            Some((
                entry[open + 1..close].trim(),
                entry[close + 1..].trim().trim_start_matches(';'),
            ))
        }
        None => Some(match entry.split_once(';') {
            Some((uri, params)) => (uri.trim(), params),
            None => (entry, ""),
        }),
    }
}

/// The byte offset of the first `target` outside a quoted string (RFC 3261
/// §25.1: a backslash inside the quotes makes the next character a
/// quoted-pair, so `\"` does not close the string).
pub(crate) fn find_outside_quotes(input: &str, target: char) -> Option<usize> {
    let mut in_quotes = false;
    let mut escaped = false;
    for (index, c) in input.char_indices() {
        if in_quotes {
            match (escaped, c) {
                (true, _) => escaped = false,
                (false, '\\') => escaped = true,
                (false, '"') => in_quotes = false,
                _ => {}
            }
        } else if c == '"' {
            in_quotes = true;
        } else if c == target {
            return Some(index);
        }
    }
    None
}

/// Split comma-separated values while respecting angle brackets and quoted
/// strings (quoted-pairs included).
/// `"A" <sip:a@x>;tag=1, "B" <sip:b@y>;tag=2` → two parts.
///
/// A `"` opens a quoted string only outside angle brackets: a raw `"` is not
/// valid inside a SIP URI (RFC 3261 §25.1), while a display name before the `<`
/// and a quoted parameter value after the `>` are. A raw `<` inside a URI is
/// invalid too, so the angle depth is a plain count, as it has always been.
///
/// A quoted string that never closes is malformed: the value is then split
/// again with quotes ignored, which cuts it at the commas outside `<...>`. A
/// well-formed quoted string is respected; a malformed one never costs an entry.
pub(crate) fn split_comma_respecting_angles(input: &str) -> Vec<&str> {
    split_commas(input, true)
        .or_else(|| split_commas(input, false))
        .unwrap_or_default()
}

/// Whether `input` ends inside a quoted string that never closes (a quote opens
/// only outside angle brackets, as in [`split_comma_respecting_angles`]).
pub(crate) fn has_unterminated_quote(input: &str) -> bool {
    split_commas(input, true).is_none()
}

/// One pass of [`split_comma_respecting_angles`]. `None` when `respect_quotes`
/// and a quoted string is still open at the end of `input`.
fn split_commas(input: &str, respect_quotes: bool) -> Option<Vec<&str>> {
    let mut parts = Vec::new();
    let mut depth = 0u32;
    let mut start = 0;
    let mut in_quotes = false;
    let mut escaped = false;

    for (i, c) in input.char_indices() {
        if in_quotes {
            match (escaped, c) {
                (true, _) => escaped = false,
                (false, '\\') => escaped = true,
                (false, '"') => in_quotes = false,
                _ => {}
            }
            continue;
        }
        match c {
            '"' if respect_quotes && depth == 0 => in_quotes = true,
            '<' => depth += 1,
            '>' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                let part = input[start..i].trim();
                if !part.is_empty() {
                    parts.push(part);
                }
                start = i + 1;
            }
            _ => {}
        }
    }
    if in_quotes {
        return None;
    }

    let last = input[start..].trim();
    if !last.is_empty() {
        parts.push(last);
    }

    Some(parts)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_bracket_inside_a_quoted_display_name_is_not_the_uri() {
        let na = NameAddr::parse("\"Old <sip:ours@192.0.2.1>\" <sip:peer@192.0.2.2>").unwrap();
        assert_eq!(na.uri.host, "192.0.2.2");
        assert_eq!(na.display_name.as_deref(), Some("Old <sip:ours@192.0.2.1>"));
    }

    #[test]
    fn a_quoted_pair_does_not_close_the_display_name_or_split_the_list() {
        let list = r#""A \" , <sip:x@192.0.2.9>" <sip:a@192.0.2.1>, "B" <sip:b@192.0.2.2>"#;
        let entries = NameAddr::parse_multi(list).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].uri.host, "192.0.2.1");
        assert_eq!(entries[1].uri.host, "192.0.2.2");
    }

    /// A raw `"` is not valid inside a SIP URI (RFC 3261 §25.1), so inside
    /// `<...>` it opens no quoted string and never swallows the next entry.
    #[test]
    fn a_quote_inside_angle_brackets_does_not_swallow_the_next_entry() {
        for list in [
            r#"<sip:a@192.0.2.1;x=">, <sip:b@192.0.2.2>"#,
            r#"<sip:a@192.0.2.1;lr?x=">, <sip:b@192.0.2.2>"#,
        ] {
            let parts = split_comma_respecting_angles(list);
            assert_eq!(parts.len(), 2, "{list}: {parts:?}");
            assert!(parts[1].contains("192.0.2.2"), "{list}");
            let entries =
                NameAddr::parse_multi(list).unwrap_or_else(|error| panic!("{list}: {error}"));
            assert_eq!(entries.len(), 2, "{list}");
        }
        // A quoted gen-value after `>` is still one quoted string.
        let parts =
            split_comma_respecting_angles(r#"<sip:a@192.0.2.1>;note="x, y", <sip:b@192.0.2.2>"#);
        assert_eq!(parts.len(), 2);
    }

    /// A quote that never closes is malformed: the list is then split as if it
    /// had no quotes, so no entry is lost to it.
    #[test]
    fn an_unterminated_quote_never_costs_an_entry() {
        for list in [
            r#""Edge <sip:a@192.0.2.1>, <sip:b@192.0.2.2>"#,
            r#"<sip:a@192.0.2.1>;x=", <sip:b@192.0.2.2>"#,
        ] {
            let parts = split_comma_respecting_angles(list);
            assert_eq!(parts.len(), 2, "{list}: {parts:?}");
            assert!(parts[1].starts_with("<sip:b@"), "{list}");
        }
    }

    #[test]
    fn a_semicolon_inside_a_quoted_parameter_value_does_not_split() {
        let na =
            NameAddr::parse(r#"<sip:ours@192.0.2.1>;expires=60;note="x;expires=0;y""#).unwrap();
        assert_eq!(na.expires, Some(60));
        assert_eq!(na.other_params.len(), 1);
        let pieces: Vec<&str> = split_params(r#"a;b="c;d\";e";f"#).collect();
        assert_eq!(pieces, vec!["a", r#"b="c;d\";e""#, "f"]);
    }

    #[test]
    fn an_entry_is_cut_into_uri_and_header_parameters() {
        assert_eq!(
            split_entry(r#""A <sip:x@h>" <sip:u@h:5060;p=1>;expires=0"#),
            Some(("sip:u@h:5060;p=1", "expires=0"))
        );
        assert_eq!(
            split_entry("SIP:u@h:5060;expires=0"),
            Some(("SIP:u@h:5060", "expires=0"))
        );
        assert_eq!(split_entry("sip:u@h"), Some(("sip:u@h", "")));
        assert_eq!(split_entry("<sip:u@h"), None);
    }

    #[test]
    fn a_comma_inside_quotes_does_not_split() {
        let entries =
            NameAddr::parse_multi(r#""Q, R" <sip:a@192.0.2.1>, <sip:b@192.0.2.2>"#).unwrap();
        assert_eq!(entries.len(), 2);
    }

    /// TS 24.229 7.9A / RFC 3840 §9: several ICSIs in one quoted,
    /// comma-separated `+g.3gpp.icsi-ref` are one binding, not five.
    #[test]
    fn several_icsis_in_one_quoted_feature_tag_are_one_binding() {
        let contact = concat!(
            "<sip:ue1@192.0.2.20;transport=ws>;+sip.ice;reg-id=1;",
            "+sip.instance=\"<urn:uuid:00000000-0000-4000-8000-000000000002>\";",
            "+g.3gpp.icsi-ref=\"urn%3Aurn-7%3A3gpp-service.ims.icsi.mcptt,",
            "urn%3Aurn-7%3A3gpp-service.ims.icsi.mcvideo,",
            "urn%3Aurn-7%3A3gpp-service.ims.icsi.mcdata,",
            "urn%3Aurn-7%3A3gpp-service.ims.icsi.mcdata.sds,",
            "urn%3Aurn-7%3A3gpp-service.ims.icsi.mcdata.fd\";",
            "+g.3gpp.mcdata.sds;+g.3gpp.mcdata.fd;expires=600",
        );
        let entries = NameAddr::parse_multi(contact).unwrap();
        assert_eq!(entries.len(), 1);
        let entry = &entries[0];
        assert_eq!(entry.expires, Some(600));
        let param = |name: &str| {
            entry
                .other_params
                .iter()
                .find(|(key, _)| key == name)
                .and_then(|(_, value)| value.clone())
        };
        assert!(param("+sip.instance")
            .unwrap()
            .contains("urn:uuid:00000000-0000-4000-8000-000000000002"));
        let icsis = param("+g.3gpp.icsi-ref").unwrap();
        assert_eq!(icsis.trim_matches('"').split(',').count(), 5, "{icsis}");
        assert!(icsis.contains("icsi.mcdata.fd"), "{icsis}");
    }

    #[test]
    fn a_quoted_comma_in_a_parameter_leaves_the_next_binding_its_own() {
        let entries = NameAddr::parse_multi(
            r#"<sip:a@192.0.2.1>;+g.3gpp.icsi-ref="u1,u2", <sip:b@192.0.2.2>;expires=60"#,
        )
        .unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].uri.host, "192.0.2.1");
        assert_eq!(entries[0].expires, None);
        assert_eq!(entries[1].uri.host, "192.0.2.2");
        assert_eq!(entries[1].expires, Some(60));
    }

    #[test]
    fn a_quoted_pair_inside_a_parameter_value_does_not_end_it() {
        let entries = NameAddr::parse_multi(
            r#"<sip:a@192.0.2.1>;note="say \"x, y\"; z";expires=30, <sip:b@192.0.2.2>"#,
        )
        .unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].expires, Some(30));
        assert_eq!(entries[1].uri.host, "192.0.2.2");
    }

    #[test]
    fn parse_display_name_and_tag() {
        let na = NameAddr::parse("\"Alice\" <sip:alice@atlanta.com>;tag=1928301774").unwrap();
        assert_eq!(na.display_name.as_deref(), Some("Alice"));
        assert_eq!(na.uri.user.as_deref(), Some("alice"));
        assert_eq!(na.uri.host, "atlanta.com");
        assert_eq!(na.tag.as_deref(), Some("1928301774"));
    }

    #[test]
    fn parse_no_display_name() {
        let na = NameAddr::parse("<sip:bob@biloxi.com>;tag=a6c85cf").unwrap();
        assert_eq!(na.display_name, None);
        assert_eq!(na.uri.user.as_deref(), Some("bob"));
        assert_eq!(na.tag.as_deref(), Some("a6c85cf"));
    }

    #[test]
    fn parse_bare_uri_with_tag() {
        let na = NameAddr::parse("sip:carol@chicago.com;tag=xyz").unwrap();
        assert_eq!(na.display_name, None);
        assert_eq!(na.uri.user.as_deref(), Some("carol"));
        assert_eq!(na.uri.host, "chicago.com");
        assert_eq!(na.tag.as_deref(), Some("xyz"));
        // tag should NOT be in URI params
        assert!(na.uri.params.is_empty());
    }

    #[test]
    fn parse_contact_with_q_and_expires() {
        let na = NameAddr::parse("<sip:alice@10.0.0.1:5060>;q=0.7;expires=3600").unwrap();
        assert_eq!(na.q, Some(0.7));
        assert_eq!(na.expires, Some(3600));
        assert_eq!(na.uri.port, Some(5060));
    }

    #[test]
    fn parse_contact_bare_uri_q_expires() {
        let na = NameAddr::parse("sip:alice@10.0.0.1:5060;q=0.8;expires=1800").unwrap();
        assert_eq!(na.q, Some(0.8));
        assert_eq!(na.expires, Some(1800));
    }

    #[test]
    fn parse_uri_with_transport_param() {
        let na = NameAddr::parse("<sip:alice@example.com;transport=tcp>;tag=abc").unwrap();
        assert_eq!(na.uri.get_param("transport"), Some("tcp"));
        assert_eq!(na.tag.as_deref(), Some("abc"));
    }

    #[test]
    fn parse_multi_contacts() {
        let input = "\"Alice\" <sip:alice@a.com>;q=0.9, <sip:bob@b.com>;q=0.5;expires=600";
        let contacts = NameAddr::parse_multi(input).unwrap();
        assert_eq!(contacts.len(), 2);
        assert_eq!(contacts[0].display_name.as_deref(), Some("Alice"));
        assert_eq!(contacts[0].q, Some(0.9));
        assert_eq!(contacts[1].uri.user.as_deref(), Some("bob"));
        assert_eq!(contacts[1].q, Some(0.5));
        assert_eq!(contacts[1].expires, Some(600));
    }

    /// A parameter inside the angle brackets belongs to the URI: `expires`
    /// there is not the Contact's (RFC 3261 §20.10), even with no header
    /// parameter after `>`.
    #[test]
    fn a_bracketed_uri_keeps_its_own_expires_parameter() {
        let parsed = NameAddr::parse("<sip:ue@198.51.100.7:6101;expires=0>").unwrap();
        assert_eq!(parsed.expires, None);
        assert!(parsed
            .uri
            .params
            .iter()
            .any(|(name, value)| name == "expires" && value.as_deref() == Some("0")));
        let bare = NameAddr::parse("sip:ue@198.51.100.7:6101;expires=0").unwrap();
        assert_eq!(bare.expires, Some(0));
    }

    #[test]
    fn contact_wildcard_classifies_every_entry_across_lines() {
        let other = "<sip:a@192.0.2.1>";
        assert_eq!(
            contact_wildcard(&[other], Some("3600")),
            ContactWildcard::Absent
        );
        assert_eq!(contact_wildcard::<&str>(&[], None), ContactWildcard::Absent);
        assert_eq!(
            contact_wildcard(&["*"], Some("0")),
            ContactWildcard::RemoveAll
        );
        assert_eq!(
            contact_wildcard(&[" * "], Some(" 0 ")),
            ContactWildcard::RemoveAll
        );
        assert_eq!(
            contact_wildcard(&["*"], Some("3600")),
            ContactWildcard::Invalid
        );
        assert_eq!(contact_wildcard(&["*"], None), ContactWildcard::Invalid);
        assert_eq!(
            contact_wildcard(&["*"], Some("never")),
            ContactWildcard::Invalid
        );
        assert_eq!(
            contact_wildcard(&["*, <sip:a@192.0.2.1>"], Some("0")),
            ContactWildcard::Invalid
        );
        assert_eq!(
            contact_wildcard(&[other, "*"], Some("0")),
            ContactWildcard::Invalid
        );
        assert_eq!(
            contact_wildcard(&["*", "*"], Some("0")),
            ContactWildcard::Invalid
        );
    }

    #[test]
    fn parse_wildcard_contact() {
        let contacts = NameAddr::parse_multi("*").unwrap();
        assert!(contacts.is_empty());
    }

    #[test]
    fn display_round_trip_angle_bracket() {
        let input = "\"Alice\" <sip:alice@atlanta.com>;tag=1928301774";
        let na = NameAddr::parse(input).unwrap();
        let serialized = na.to_string();
        let reparsed = NameAddr::parse(&serialized).unwrap();
        assert_eq!(na.display_name, reparsed.display_name);
        assert_eq!(na.uri.user, reparsed.uri.user);
        assert_eq!(na.uri.host, reparsed.uri.host);
        assert_eq!(na.tag, reparsed.tag);
    }

    #[test]
    fn display_contact_with_params() {
        let na = NameAddr::parse("<sip:alice@10.0.0.1:5060>;q=0.7;expires=3600").unwrap();
        let s = na.to_string();
        assert!(s.contains(";q=0.7"));
        assert!(s.contains(";expires=3600"));
    }

    #[test]
    fn missing_angle_bracket_close() {
        assert!(NameAddr::parse("\"Alice\" <sip:alice@x.com").is_err());
    }

    #[test]
    fn unquoted_display_name() {
        let na = NameAddr::parse("Bob Smith <sip:bob@biloxi.com>;tag=abc").unwrap();
        assert_eq!(na.display_name.as_deref(), Some("Bob Smith"));
    }

    #[test]
    fn tel_uri_with_tag() {
        let na = NameAddr::parse(
            "<tel:8367;phone-context=ims.mnc001.mcc001.3gppnetwork.org>;tag=0TleWIZ",
        )
        .unwrap();
        assert_eq!(na.uri.scheme, "tel");
        assert_eq!(na.uri.user.as_deref(), Some("8367"));
        assert_eq!(na.tag.as_deref(), Some("0TleWIZ"));
    }

    #[test]
    fn tel_uri_global_with_tag() {
        let na = NameAddr::parse("<tel:+15551234567>;tag=abc123").unwrap();
        assert_eq!(na.uri.scheme, "tel");
        assert_eq!(na.uri.user.as_deref(), Some("+15551234567"));
        assert_eq!(na.tag.as_deref(), Some("abc123"));
    }

    #[test]
    fn reversed_angle_brackets_do_not_panic() {
        // Regression: a '>' appearing before the first '<' must NOT panic the
        // `&input[lt_pos+1..gt_pos]` slice (reversed range). Live-confirmed DoS:
        // `From: ><sip:a@b>` panicked at nameaddr.rs:50
        // ("byte range starts at 2 but ends at 0") and dropped the request.
        // Post-fix the parser is lenient: the stray leading '>' is swallowed and
        // the bracketed URI still parses — the point is it does NOT panic.
        let poisoned = NameAddr::parse("><sip:audit@example.com>;tag=poc1").unwrap();
        assert_eq!(poisoned.uri.user.as_deref(), Some("audit"));
        assert_eq!(poisoned.tag.as_deref(), Some("poc1"));
        assert!(NameAddr::parse("><sip:alice@atlanta.com>").is_ok());
        // Lone '>' with no '<' at all → bare-URI form → rejected as a bad URI
        // (a graceful Err, never a panic).
        assert!(NameAddr::parse(">").is_err());
    }

    #[test]
    fn reversed_angle_brackets_multi_do_not_panic() {
        // Same class via the Contact multi-value path used by registrar.save().
        assert!(NameAddr::parse_multi("><sip:a@b>").is_ok());
    }

    #[test]
    fn gt_inside_quoted_display_name_parses() {
        // A '>' inside the quoted display name (before the real '<') is legal and
        // must resolve to the actual closing bracket, not the inner '>'.
        let na = NameAddr::parse("\"a>b\" <sip:alice@atlanta.com>;tag=1").unwrap();
        assert_eq!(na.uri.user.as_deref(), Some("alice"));
        assert_eq!(na.tag.as_deref(), Some("1"));
    }
}
