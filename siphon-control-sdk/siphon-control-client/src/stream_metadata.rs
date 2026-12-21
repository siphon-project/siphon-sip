//! The per-attach `metadata` a takeover bridge hands the bot.

/// Longest `metadata` the server and the media engine accept, as its compact
/// JSON serialization, in bytes.
pub const MAX_STREAM_METADATA_BYTES: usize = 4096;

/// An opaque JSON object a takeover bridge ([`crate::sip::StreamOptions::bridge`])
/// hands the bot as `metadata` in the `start` frame its socket opens with: for
/// instance why a caller is handed back to it, so the bot can tell that from a
/// new caller before any audio flows.
///
/// It belongs to one `stream_start`: a re-point sends its own value, and one
/// without sends none. Built only from an object of at most
/// [`MAX_STREAM_METADATA_BYTES`] serialized bytes, the bound the server and
/// the engine enforce. The server never logs it nor repeats it back, and
/// `Debug` prints only its size.
#[derive(Clone)]
pub struct StreamMetadata {
    object: serde_json::Map<String, serde_json::Value>,
    /// The compact serialization: the size the bound is checked on, and what
    /// equality compares.
    compact: String,
}

/// Why a value is not a [`StreamMetadata`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StreamMetadataError {
    /// Not a JSON object (an array, string, number, boolean or null).
    #[error("stream metadata must be a JSON object")]
    NotAnObject,
    /// Longer than [`MAX_STREAM_METADATA_BYTES`] serialized.
    #[error("stream metadata is {length} bytes serialized, the limit is {maximum}")]
    TooLarge {
        /// Its compact serialized length.
        length: usize,
        /// [`MAX_STREAM_METADATA_BYTES`].
        maximum: usize,
    },
}

impl StreamMetadata {
    /// The metadata `object`, refused when it serializes past
    /// [`MAX_STREAM_METADATA_BYTES`].
    pub fn new(
        object: serde_json::Map<String, serde_json::Value>,
    ) -> Result<Self, StreamMetadataError> {
        let compact = serde_json::Value::Object(object.clone()).to_string();
        if compact.len() > MAX_STREAM_METADATA_BYTES {
            return Err(StreamMetadataError::TooLarge {
                length: compact.len(),
                maximum: MAX_STREAM_METADATA_BYTES,
            });
        }
        Ok(Self { object, compact })
    }

    /// The object itself.
    pub fn as_object(&self) -> &serde_json::Map<String, serde_json::Value> {
        &self.object
    }

    /// Its compact serialized length in bytes.
    pub fn len(&self) -> usize {
        self.compact.len()
    }

    /// Whether it is the empty object `{}`.
    pub fn is_empty(&self) -> bool {
        self.object.is_empty()
    }

    pub(crate) fn to_json(&self) -> serde_json::Value {
        serde_json::Value::Object(self.object.clone())
    }
}

impl TryFrom<serde_json::Value> for StreamMetadata {
    type Error = StreamMetadataError;

    fn try_from(value: serde_json::Value) -> Result<Self, Self::Error> {
        match value {
            serde_json::Value::Object(object) => Self::new(object),
            _ => Err(StreamMetadataError::NotAnObject),
        }
    }
}

impl PartialEq for StreamMetadata {
    fn eq(&self, other: &Self) -> bool {
        self.compact == other.compact
    }
}

impl Eq for StreamMetadata {}

/// Hand-written: the object may carry identifiers, so only its size prints.
impl std::fmt::Debug for StreamMetadata {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "StreamMetadata({} bytes)", self.compact.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn an_object_within_the_bound_is_metadata() {
        let metadata = StreamMetadata::try_from(json!({"reason": "breakout"})).expect("object");
        assert_eq!(metadata.to_json(), json!({"reason": "breakout"}));
        assert_eq!(metadata.len(), r#"{"reason":"breakout"}"#.len());
    }

    #[test]
    fn anything_but_an_object_is_refused() {
        for value in [
            json!([1]),
            json!("x"),
            json!(1),
            json!(true),
            serde_json::Value::Null,
        ] {
            assert_eq!(
                StreamMetadata::try_from(value.clone()),
                Err(StreamMetadataError::NotAnObject),
                "{value}"
            );
        }
    }

    #[test]
    fn past_the_bound_is_refused_with_its_size() {
        let at_bound = "a".repeat(MAX_STREAM_METADATA_BYTES - r#"{"b":""}"#.len());
        assert!(StreamMetadata::try_from(json!({ "b": at_bound })).is_ok());
        let over = "a".repeat(MAX_STREAM_METADATA_BYTES);
        match StreamMetadata::try_from(json!({ "b": over })) {
            Err(StreamMetadataError::TooLarge { length, maximum }) => {
                assert_eq!(maximum, MAX_STREAM_METADATA_BYTES);
                assert!(length > maximum);
            }
            other => panic!("expected too large, got {other:?}"),
        }
    }

    #[test]
    fn debug_prints_the_size_never_the_content() {
        let metadata =
            StreamMetadata::try_from(json!({"caller": "subscriber-secret"})).expect("object");
        let printed = format!("{metadata:?}");
        assert!(!printed.contains("subscriber-secret"), "{printed}");
        assert!(printed.contains("bytes"), "{printed}");
    }
}
