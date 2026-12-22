//! Diameter in a call's capture.
//!
//! A Diameter session is tied to a call by its Session-Id: whatever runs it
//! for the call ([`Spool::bind_diameter`]: a script's `call_id=`, the Ro
//! credit control of `call.ro_authorize`, the automatic Rf accounting) binds
//! the Session-Id to the call's Call-ID, and from then on every message of the
//! session that crosses a Diameter connection, either way, is written into
//! that call's file: requests, answers, the peer's RAR or ASR, the STR.
//!
//! A binding lives as long as the capture: the writer removes the call's
//! bindings when it closes the file, so a message after the call's linger
//! goes nowhere and the map drains with the calls.

use std::borrow::Cow;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::SystemTime;

use bytes::Bytes;

use super::{CallPcap, Command, Shared, Spool};
use crate::diameter::wire::{self, Endpoints};
use crate::transport::Transport;

impl Spool {
    /// Bind the Diameter session `session_id` to the capture of `sip_call_id`.
    /// Returns whether it was bound: not when the call is not captured, when
    /// `capture.pcap.include` leaves Diameter out, or when the capture has
    /// already closed.
    pub fn bind_diameter(&self, session_id: &str, sip_call_id: &str) -> bool {
        if !self.shared.settings.include_diameter || session_id.is_empty() {
            return false;
        }
        let Some(call) = self.capture_of(sip_call_id) else {
            return false;
        };
        if call.stopped.load(Ordering::Acquire) {
            return false;
        }
        let mut sessions = lock(&call);
        // Closed between the lookup and the lock: its bindings are gone and a
        // new one would never be removed.
        let Some(sessions) = sessions.as_mut() else {
            return false;
        };
        let previous = self
            .shared
            .diameter_bindings
            .insert(session_id.to_string(), Arc::clone(&call));
        match previous {
            Some(previous) if Arc::ptr_eq(&previous, &call) => return true,
            Some(_) => {}
            None => {
                self.shared.diameter_bound.fetch_add(1, Ordering::AcqRel);
            }
        }
        sessions.push(session_id.to_string());
        true
    }

    /// Write one Diameter message into the capture its session is bound to,
    /// if any. Secret AVPs are zeroed first ([`wire::mask_secrets`]).
    ///
    /// `outbound` is whether siphon sent it. Never blocks: a lookup and a
    /// queue push, the copy only for a bound session.
    pub fn record_diameter(&self, outbound: bool, endpoints: &Endpoints, message: &[u8]) {
        if self.shared.diameter_bound.load(Ordering::Relaxed) == 0 {
            return;
        }
        let Some(session_id) = wire::session_id(message) else {
            return;
        };
        let Some(call) = self
            .shared
            .diameter_bindings
            .get(session_id)
            .map(|entry| Arc::clone(&entry))
        else {
            return;
        };
        if call.stopped.load(Ordering::Acquire) {
            return;
        }
        let (source, destination) = if outbound {
            (endpoints.local, endpoints.remote)
        } else {
            (endpoints.remote, endpoints.local)
        };
        let payload = match wire::mask_secrets(message) {
            Cow::Borrowed(bytes) => Bytes::copy_from_slice(bytes),
            Cow::Owned(bytes) => Bytes::from(bytes),
        };
        let queued = self.send_data(Command::Frame {
            call_id: call.id,
            timestamp: SystemTime::now(),
            source,
            destination,
            transport: if endpoints.sctp {
                Transport::Sctp
            } else {
                Transport::Tcp
            },
            payload,
            diameter: true,
        });
        if !queued {
            call.dropped.fetch_add(1, Ordering::Relaxed);
            self.note_dropped();
        }
    }

    /// Diameter sessions bound to an open capture, for the leak tests and
    /// the gauge.
    pub fn diameter_bindings(&self) -> usize {
        self.shared.diameter_bound.load(Ordering::Acquire)
    }
}

/// Remove every binding of `call`, which is closing; later binds are refused.
pub(super) fn unbind_diameter(shared: &Shared, call: &Arc<CallPcap>) {
    let Some(sessions) = lock(call).take() else {
        return;
    };
    for session_id in sessions {
        if shared
            .diameter_bindings
            .remove_if(&session_id, |_, bound| Arc::ptr_eq(bound, call))
            .is_some()
        {
            shared.diameter_bound.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

fn lock(call: &CallPcap) -> std::sync::MutexGuard<'_, Option<Vec<String>>> {
    match call.diameter_sessions.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}
