//! Where the media engine's data-channel events for an app's data-only call
//! go: the session that owns the call.
//!
//! The engine's events reach siphon on one stream, consumed by the
//! dispatcher. A data-channel event names the data call (`call_id`,
//! `from_tag`) the app's session made, so the session registers here for its
//! call and the dispatcher hands each event over without knowing about apps.

use std::sync::OnceLock;

use dashmap::DashMap;

use crate::rtpengine::data_channel::DataChannelEvent;

/// Sessions by the data call they own.
#[derive(Debug, Default)]
pub struct AppChannels {
    by_call: DashMap<(String, String), flume::Sender<DataChannelEvent>>,
}

impl AppChannels {
    /// Send the data call's events to `sender` until [`Self::unsubscribe`].
    pub fn subscribe(
        &self,
        call_id: &str,
        from_tag: &str,
        sender: flume::Sender<DataChannelEvent>,
    ) {
        self.by_call
            .insert((call_id.to_owned(), from_tag.to_owned()), sender);
    }

    /// Stop sending the data call's events; whether it was subscribed.
    pub fn unsubscribe(&self, call_id: &str, from_tag: &str) -> bool {
        self.by_call
            .remove(&(call_id.to_owned(), from_tag.to_owned()))
            .is_some()
    }

    /// Hand `event` to the session that owns its call. False when none does,
    /// or the session has gone; a session that has gone is forgotten.
    pub fn deliver(&self, event: DataChannelEvent) -> bool {
        let key = (event.call_id.clone(), event.from_tag.clone());
        let Some(sender) = self.by_call.get(&key).map(|entry| entry.value().clone()) else {
            return false;
        };
        if sender.send(event).is_ok() {
            return true;
        }
        self.by_call
            .remove_if(&key, |_, current| current.same_channel(&sender));
        false
    }

    /// How many data calls are subscribed.
    pub fn len(&self) -> usize {
        self.by_call.len()
    }

    /// Whether no data call is subscribed.
    pub fn is_empty(&self) -> bool {
        self.by_call.is_empty()
    }
}

/// The process's registry, which the dispatcher delivers into.
pub fn channels() -> &'static AppChannels {
    static CHANNELS: OnceLock<AppChannels> = OnceLock::new();
    CHANNELS.get_or_init(AppChannels::default)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rtpengine::data_channel::DataChannelEventKind;

    fn event(call_id: &str) -> DataChannelEvent {
        DataChannelEvent {
            call_id: call_id.to_owned(),
            from_tag: "tag-1".to_owned(),
            label: "chat".to_owned(),
            stream_id: 2,
            kind: DataChannelEventKind::Open {
                protocol: String::new(),
            },
        }
    }

    #[test]
    fn an_event_reaches_the_session_that_owns_its_call_and_no_other() {
        let channels = AppChannels::default();
        let (owner, owned) = flume::unbounded();
        let (other, unowned) = flume::unbounded();
        channels.subscribe("data-1", "tag-1", owner);
        channels.subscribe("data-2", "tag-1", other);
        assert!(channels.deliver(event("data-1")));
        assert_eq!(
            owned.try_recv().map(|event| event.call_id),
            Ok("data-1".to_owned())
        );
        assert!(unowned.try_recv().is_err());
        assert!(!channels.deliver(event("data-3")), "nobody owns it");
    }

    #[test]
    fn the_from_tag_is_part_of_the_key() {
        let channels = AppChannels::default();
        let (owner, _owned) = flume::unbounded();
        channels.subscribe("data-1", "other-tag", owner);
        assert!(!channels.deliver(event("data-1")));
    }

    #[test]
    fn a_session_that_has_gone_is_forgotten() {
        let channels = AppChannels::default();
        let (owner, owned) = flume::unbounded();
        channels.subscribe("data-1", "tag-1", owner);
        drop(owned);
        assert!(!channels.deliver(event("data-1")));
        assert!(channels.is_empty());
    }

    #[test]
    fn unsubscribing_drains_the_registry() {
        let channels = std::sync::Arc::new(AppChannels::default());
        let threads: Vec<_> = (0..8)
            .map(|thread| {
                let channels = channels.clone();
                std::thread::spawn(move || {
                    for call in 0..250 {
                        let id = format!("data-{thread}-{call}");
                        let (sender, receiver) = flume::unbounded();
                        channels.subscribe(&id, "tag-1", sender);
                        assert!(channels.deliver(event(&id)));
                        assert!(receiver.try_recv().is_ok());
                        assert!(channels.unsubscribe(&id, "tag-1"));
                    }
                })
            })
            .collect();
        for thread in threads {
            thread.join().expect("no panic");
        }
        assert_eq!(channels.len(), 0);
    }
}
