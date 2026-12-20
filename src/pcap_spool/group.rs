//! The legs of one call, each with a capture of its own.
//!
//! A B2BUA call is two dialogs or more (the caller's, and one per callee it
//! dialled: a fork, a failover, a transfer's new leg), and each is a file of its
//! own, named after that leg's own Call-ID and holding only that leg's SIP. The
//! group is what ties them back into a call: the A-leg's Call-ID names it, the
//! call's capture decision and media policy are shared by every leg, a call
//! that ends ends every leg, and each leg's sidecar lists the others.

use std::sync::{Arc, Mutex, MutexGuard, Weak};

use super::media::CapturePayloadPolicy;
use super::sidecar::LegSummary;
use super::spool::CallPcap;
use super::CaptureMode;

/// A leg the group knows of, whether its file is open or already closed.
#[derive(Debug, Clone)]
struct LegRecord {
    sip_call_id: String,
    /// The file-name stem of the leg's capture.
    name: String,
    /// `None` for the leg the call was captured under (the A-leg, or the
    /// proxied dialog); a later leg is `b`, `b2`, `b3` in creation order.
    label: Option<String>,
}

#[derive(Debug, Default)]
struct Inner {
    records: Vec<LegRecord>,
    live: Vec<Weak<CallPcap>>,
    /// B-legs added so far, to label the next.
    later_legs: usize,
}

#[derive(Debug)]
pub(super) struct Group {
    /// The call's key: the A-leg's Call-ID, or the proxied dialog's.
    key: String,
    inner: Mutex<Inner>,
    /// What the media engine is asked to keep for every leg of the call.
    media: Mutex<Option<CapturePayloadPolicy>>,
}

impl Group {
    pub(super) fn new(key: &str) -> Arc<Self> {
        Arc::new(Self {
            key: key.to_string(),
            inner: Mutex::new(Inner::default()),
            media: Mutex::new(None),
        })
    }

    pub(super) fn key(&self) -> &str {
        &self.key
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        match self.inner.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    /// Add `leg` to the group. A leg already in it changes nothing.
    pub(super) fn add(&self, leg: &Arc<CallPcap>) {
        let mut inner = self.lock();
        if inner
            .records
            .iter()
            .any(|record| record.sip_call_id == leg.sip_call_id())
        {
            return;
        }
        let label = if inner.records.is_empty() {
            None
        } else {
            inner.later_legs += 1;
            Some(if inner.later_legs == 1 {
                "b".to_string()
            } else {
                format!("b{}", inner.later_legs)
            })
        };
        inner.records.push(LegRecord {
            sip_call_id: leg.sip_call_id().to_string(),
            name: leg.name().to_string(),
            label,
        });
        inner.live.push(Arc::downgrade(leg));
    }

    /// Take `sip_call_id` out of the group: the leg moved to another call.
    pub(super) fn remove(&self, sip_call_id: &str) {
        let mut inner = self.lock();
        inner
            .records
            .retain(|record| record.sip_call_id != sip_call_id);
        inner.live.retain(|weak| {
            weak.upgrade()
                .is_some_and(|leg| leg.sip_call_id() != sip_call_id)
        });
    }

    /// The legs whose capture is still open.
    pub(super) fn live_legs(&self) -> Vec<Arc<CallPcap>> {
        let mut inner = self.lock();
        inner.live.retain(|weak| weak.strong_count() > 0);
        inner.live.iter().filter_map(Weak::upgrade).collect()
    }

    /// Every leg known so far, labelled, for a sidecar.
    pub(super) fn summaries(&self, mode: CaptureMode) -> Vec<LegSummary> {
        self.lock()
            .records
            .iter()
            .map(|record| LegSummary {
                leg: record.label.clone().unwrap_or_else(|| match mode {
                    CaptureMode::B2bua => "a".to_string(),
                    CaptureMode::Proxy => "proxy".to_string(),
                }),
                sip_call_id: record.sip_call_id.clone(),
                file: format!("{}.pcap", record.name),
            })
            .collect()
    }

    /// This leg's label.
    pub(super) fn label_of(&self, sip_call_id: &str, mode: CaptureMode) -> String {
        self.summaries(mode)
            .into_iter()
            .find(|summary| summary.sip_call_id == sip_call_id)
            .map(|summary| summary.leg)
            .unwrap_or_else(|| "a".to_string())
    }

    pub(super) fn media_policy(&self) -> Option<CapturePayloadPolicy> {
        match self.media.lock() {
            Ok(guard) => *guard,
            Err(poisoned) => *poisoned.into_inner(),
        }
    }

    pub(super) fn set_media(&self, policy: Option<CapturePayloadPolicy>) {
        let mut guard = match self.media.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        *guard = policy;
    }
}
