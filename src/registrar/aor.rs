//! The canonical form of an Address of Record, the key every binding is stored
//! and looked up under (RFC 3261 §10.3 step 5, compared per §19.1.4).

use std::borrow::Cow;

/// Address of Record — the canonical URI that contacts bind to.
/// Typically `sip:user@domain`.
pub type Aor = String;

/// Normalize a URI string to canonical AoR form (RFC 3261 §10.3 step 5).
///
/// - Strip surrounding angle brackets.
/// - If the input has no `sip:`/`sips:` scheme, prepend `sip:`.
/// - Remove URI parameters (`;…`) and headers (`?…`) that follow the host. A
///   `;` inside the user part (a telephone-subscriber's `phone-context`,
///   §25.1) belongs to the user and stays.
/// - Lowercase the scheme and the host (§19.1.4 compares them
///   case-insensitively); the user part stays case-sensitive.
/// - Decode `%HH` escapes of unreserved characters in the user part; §19.1.4
///   makes only characters outside the reserved set equal to their escaped
///   form, so reserved and control escapes stay escaped, hex uppercased.
/// - Remove the scheme's own default port (`:5060` on `sip:`, `:5061` on
///   `sips:`). §19.1.4 would keep it, but a UA routinely registers
///   `sip:bob@example.com` and is then called at `sip:bob@example.com:5060`,
///   and both name the same user. Any other port, including the *other*
///   scheme's default, is explicit and stays.
///
/// The same canonicalization is applied at the Python API boundary and
/// when populating the alias index, so both writes and reads of an AoR
/// land on the same key regardless of how the input is spelled.
pub fn normalize_aor(uri: &str) -> Aor {
    normalize_aor_cow(uri).into_owned()
}

/// The canonical form of an AoR, borrowing when the input is already canonical.
///
/// Every registrar key is stored canonicalised, so this runs on the lookup path
/// as well as the write path — and the input is almost always already canonical
/// there, because the scripting API canonicalises at its own boundary. Trimming
/// in place and only allocating when something has to be rewritten (a scheme to
/// prepend or lowercase, an uppercase host, an escape) keeps a lookup free of
/// allocations.
pub fn normalize_aor_cow(uri: &str) -> Cow<'_, str> {
    let uri = uri.trim_start_matches('<').trim_end_matches('>');

    let (scheme, rest) = split_aor_scheme(uri);
    // The userinfo ends at the last `@`: `@` may appear in neither a URI
    // parameter nor a header unescaped, so a later one cannot exist.
    let (user, host_and_more) = match rest.rfind('@') {
        Some(at) => (Some(&rest[..at]), &rest[at + 1..]),
        None => (None, rest),
    };
    // Parameters and headers are not part of the identity.
    let hostport = host_and_more
        .split([';', '?'])
        .next()
        .unwrap_or(host_and_more);
    // Nor is the scheme's own default port; see `normalize_aor`.
    let sips = scheme.is_some_and(|scheme| scheme.eq_ignore_ascii_case("sips"));
    let default_port = if sips { ":5061" } else { ":5060" };
    let hostport = hostport.strip_suffix(default_port).unwrap_or(hostport);

    let canonical_scheme = matches!(scheme, Some("sip" | "sips"));
    let canonical_host = !hostport.bytes().any(|byte| byte.is_ascii_uppercase());
    let canonical_user = user.is_none_or(|user| !user.contains('%'));
    if canonical_scheme && canonical_host && canonical_user {
        // Everything kept is one prefix of the input: scheme, user, host.
        let kept = uri.len() - host_and_more.len() + hostport.len();
        return Cow::Borrowed(&uri[..kept]);
    }

    let mut canonical = String::with_capacity(uri.len() + 4);
    canonical.push_str(if sips { "sips:" } else { "sip:" });
    if let Some(user) = user {
        push_unescaped_user(&mut canonical, user);
        canonical.push('@');
    }
    canonical.extend(
        hostport
            .chars()
            .map(|character| character.to_ascii_lowercase()),
    );
    Cow::Owned(canonical)
}

/// Split a `sip:`/`sips:` scheme (any case) off an AoR. Returns the scheme as
/// written and the rest; no scheme yields `None` and the whole input.
fn split_aor_scheme(uri: &str) -> (Option<&str>, &str) {
    for scheme in ["sips", "sip"] {
        let prefix_length = scheme.len() + 1;
        if uri.len() >= prefix_length
            && uri.as_bytes()[scheme.len()] == b':'
            && uri[..scheme.len()].eq_ignore_ascii_case(scheme)
        {
            return (Some(&uri[..scheme.len()]), &uri[prefix_length..]);
        }
    }
    (None, uri)
}

/// Append `user` with every escape of an unreserved character decoded
/// (RFC 3261 §19.1.4; unreserved = alphanum / mark, §25.1). Any other
/// well-formed escape stays escaped with its hex uppercased, so `%2f` and
/// `%2F` key the same; a malformed `%` is copied as written.
fn push_unescaped_user(canonical: &mut String, user: &str) {
    let bytes = user.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            let high = (bytes[index + 1] as char).to_digit(16);
            let low = (bytes[index + 2] as char).to_digit(16);
            if let (Some(high), Some(low)) = (high, low) {
                let decoded = (high * 16 + low) as u8;
                if decoded.is_ascii_alphanumeric() || b"-_.!~*'()".contains(&decoded) {
                    canonical.push(decoded as char);
                } else {
                    canonical.push('%');
                    canonical.push(bytes[index + 1].to_ascii_uppercase() as char);
                    canonical.push(bytes[index + 2].to_ascii_uppercase() as char);
                }
                index += 3;
                continue;
            }
        }
        // Copy up to the next `%` in one go; the slice boundaries are ASCII
        // `%` bytes, so they are always char boundaries.
        let next = bytes[index + 1..]
            .iter()
            .position(|&byte| byte == b'%')
            .map_or(bytes.len(), |offset| index + 1 + offset);
        canonical.push_str(&user[index..next]);
        index = next;
    }
}
