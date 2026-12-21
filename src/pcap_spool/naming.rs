//! Where a call's file goes and what it is called.
//!
//! The name is derived from the A-leg Call-ID and is a stable key: the media
//! side of a capture is told the same name so the two files belong together.
//! It therefore has to satisfy the media engine's rule for a capture name
//! (1 to 128 bytes of `[A-Za-z0-9._-]`, not starting with `.`), whatever a peer
//! put in its Call-ID.

use chrono::{Datelike, Timelike};
use sha2::{Digest, Sha256};
use std::path::PathBuf;

/// Longest run of the Call-ID kept in a sanitised name. The name stays well
/// under the 128-byte limit with the hash suffix and a collision suffix added.
const MAX_STEM_BYTES: usize = 64;

/// The longest Call-ID used verbatim as a file name.
const MAX_VERBATIM_BYTES: usize = 96;

fn is_name_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-')
}

/// The file-name stem for a Call-ID: the Call-ID itself when it is already
/// safe and short, else its safe characters with a short hash of the original
/// appended, so two Call-IDs that sanitise alike (`a@b` and `a_b`) still get
/// different files.
pub fn capture_file_name(call_id: &str) -> String {
    let bytes = call_id.as_bytes();
    let verbatim = !bytes.is_empty()
        && bytes.len() <= MAX_VERBATIM_BYTES
        && bytes.first() != Some(&b'.')
        && bytes.iter().all(|byte| is_name_byte(*byte));
    if verbatim {
        return call_id.to_string();
    }
    let digest = Sha256::digest(bytes);
    let suffix: String = digest
        .iter()
        .take(4)
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let stem: String = bytes
        .iter()
        .take(MAX_STEM_BYTES)
        .map(|byte| {
            if is_name_byte(*byte) {
                char::from(*byte)
            } else {
                '_'
            }
        })
        .collect();
    let stem = stem.trim_start_matches('.');
    if stem.is_empty() {
        format!("call-{suffix}")
    } else {
        format!("{stem}-{suffix}")
    }
}

/// `layout` rendered for `unix_seconds` in UTC. Only `%Y %m %d %H` are
/// substituted; the configuration refuses any other token at load.
pub fn render_layout(layout: &str, unix_seconds: i64) -> PathBuf {
    let moment = chrono::DateTime::from_timestamp(unix_seconds, 0).unwrap_or_default();
    let mut rendered = String::with_capacity(layout.len() + 8);
    let mut characters = layout.chars();
    while let Some(character) = characters.next() {
        if character != '%' {
            rendered.push(character);
            continue;
        }
        match characters.next() {
            Some('Y') => rendered.push_str(&format!("{:04}", moment.year())),
            Some('m') => rendered.push_str(&format!("{:02}", moment.month())),
            Some('d') => rendered.push_str(&format!("{:02}", moment.day())),
            Some('H') => rendered.push_str(&format!("{:02}", moment.hour())),
            Some(other) => {
                rendered.push('%');
                rendered.push(other);
            }
            None => rendered.push('%'),
        }
    }
    PathBuf::from(rendered)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The media engine's rule for a capture name.
    fn is_valid_capture_name(name: &str) -> bool {
        !name.is_empty()
            && name.len() <= 128
            && !name.starts_with('.')
            && name.bytes().all(is_name_byte)
    }

    #[test]
    fn a_safe_short_call_id_is_used_as_it_is() {
        assert_eq!(capture_file_name("call-one.2_x"), "call-one.2_x");
    }

    #[test]
    fn an_at_sign_is_replaced_and_a_hash_added() {
        let name = capture_file_name("call-one@192.0.2.1");
        assert!(name.starts_with("call-one_192.0.2.1-"), "{name}");
        assert!(is_valid_capture_name(&name));
    }

    #[test]
    fn call_ids_that_sanitise_alike_get_different_names() {
        assert_ne!(capture_file_name("a@b"), capture_file_name("a_b"));
        assert_ne!(capture_file_name("a@b"), capture_file_name("a/b"));
    }

    #[test]
    fn hostile_call_ids_still_give_a_valid_name() {
        let long = "x".repeat(5000);
        let hostile = [
            "",
            ".",
            "..",
            "../../etc/passwd",
            ".hidden",
            "a/b\\c",
            "with space\tand\ttabs",
            "nul\0byte",
            "\u{1F600}\u{1F600}",
            long.as_str(),
        ];
        for call_id in hostile {
            let name = capture_file_name(call_id);
            assert!(is_valid_capture_name(&name), "{call_id:?} -> {name:?}");
            assert!(!name.contains('/'));
        }
    }

    #[test]
    fn the_name_is_stable() {
        assert_eq!(
            capture_file_name("call-one@192.0.2.1"),
            capture_file_name("call-one@192.0.2.1")
        );
    }

    #[test]
    fn a_leading_dot_is_never_kept() {
        assert!(!capture_file_name(".x").starts_with('.'));
        assert!(!capture_file_name("...").starts_with('.'));
    }

    #[test]
    fn the_layout_renders_utc_date_and_hour() {
        // 2026-03-04 05:06:07 UTC
        let moment = 1_772_600_767;
        assert_eq!(
            render_layout("%Y-%m-%d/%H", moment),
            PathBuf::from("2026-03-04/05")
        );
        assert_eq!(
            render_layout("%Y/%m/%d", moment),
            PathBuf::from("2026/03/04")
        );
        assert_eq!(render_layout("flat", moment), PathBuf::from("flat"));
    }
}
