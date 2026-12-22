//! Diameter and SBI in a call's capture.
//!
//! A Diameter session is tied to a call by its Session-Id: whatever runs it
//! for the call ([`Spool::bind_diameter`]: a script's `call_id=`, the Ro
//! credit control of `call.ro_authorize`, the automatic Rf accounting) binds
//! the Session-Id to the call's Call-ID, and from then on every message of the
//! session that crosses a Diameter connection, either way, is written into
//! that call's file: requests, answers, the peer's RAR or ASR, the STR.
//!
//! An SBI app session is tied the same way by its app-session id
//! ([`Spool::bind_sbi`], when `sbi.create_session(sip_call_id=)` learns it):
//! the create exchange is filed by the Call-ID, the update, the delete and the
//! PCF's notifications follow the id.
//!
//! A binding lives as long as the capture: the writer removes the call's
//! bindings when it closes the file, so a message after the call's linger
//! goes nowhere and the maps drain with the calls.

use std::borrow::Cow;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::SystemTime;

use bytes::Bytes;
use dashmap::DashMap;

use super::{CallPcap, Command, Shared, Spool};
use crate::diameter::wire::{self, Endpoints};
use crate::pcap_spool::http::Exchange;
use crate::transport::Transport;

/// One session bound to a capture, so the capture can unbind it.
#[derive(Debug)]
pub(crate) enum Binding {
    Diameter(String),
    Sbi(String),
}

/// Session key to the capture its messages go to, with a count read without
/// touching the map, so a tap with nothing bound is one relaxed load.
#[derive(Default)]
pub(super) struct Bindings {
    map: DashMap<String, Arc<CallPcap>>,
    count: AtomicUsize,
}

impl Bindings {
    fn is_empty(&self) -> bool {
        self.count.load(Ordering::Relaxed) == 0
    }

    fn get(&self, key: &str) -> Option<Arc<CallPcap>> {
        self.map.get(key).map(|entry| Arc::clone(&entry))
    }

    pub(super) fn len(&self) -> usize {
        self.count.load(Ordering::Acquire)
    }

    /// Bind `key` to `call` unless the capture is stopped or closed. A key
    /// bound to another capture moves to this one.
    fn bind(&self, key: &str, call: &Arc<CallPcap>, binding: fn(String) -> Binding) -> bool {
        if call.stopped.load(Ordering::Acquire) {
            return false;
        }
        let mut bound = lock(call);
        // Closed between the lookup and the lock: its bindings are gone and a
        // new one would never be removed.
        let Some(bound) = bound.as_mut() else {
            return false;
        };
        match self.map.insert(key.to_string(), Arc::clone(call)) {
            Some(previous) if Arc::ptr_eq(&previous, call) => return true,
            Some(_) => {}
            None => {
                self.count.fetch_add(1, Ordering::AcqRel);
            }
        }
        bound.push(binding(key.to_string()));
        true
    }

    fn unbind(&self, key: &str, call: &Arc<CallPcap>) {
        if self
            .map
            .remove_if(key, |_, bound| Arc::ptr_eq(bound, call))
            .is_some()
        {
            self.count.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

/// The capture an SBI exchange is written into, found before the request is
/// sent so the request is only copied for a captured call.
pub struct SbiTarget(Arc<CallPcap>);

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
        self.shared
            .diameter
            .bind(session_id, &call, Binding::Diameter)
    }

    /// Write one Diameter message into the capture its session is bound to,
    /// if any. Secret AVPs are zeroed first ([`wire::mask_secrets`]).
    ///
    /// `outbound` is whether siphon sent it. Never blocks: a lookup and a
    /// queue push, the copy only for a bound session.
    pub fn record_diameter(&self, outbound: bool, endpoints: &Endpoints, message: &[u8]) {
        if self.shared.diameter.is_empty() {
            return;
        }
        let Some(session_id) = wire::session_id(message) else {
            return;
        };
        let Some(call) = self.shared.diameter.get(session_id) else {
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
        self.shared.diameter.len()
    }

    /// Bind the SBI app session `app_session_id` to the capture of
    /// `sip_call_id`, so its later exchanges and the PCF's notifications land
    /// in that call's file. Refused as [`Spool::bind_diameter`] is, with
    /// `capture.pcap.include` read for `sbi`.
    pub fn bind_sbi(&self, app_session_id: &str, sip_call_id: &str) -> bool {
        if !self.shared.settings.include_sbi || app_session_id.is_empty() {
            return false;
        }
        let Some(call) = self.capture_of(sip_call_id) else {
            return false;
        };
        self.shared.sbi.bind(app_session_id, &call, Binding::Sbi)
    }

    /// The capture an exchange goes to: the call's, when the caller names a
    /// captured call, else the one `app_session_id` is bound to. `None` when
    /// SBI is not included, or neither finds an open, running capture.
    pub fn sbi_target(
        &self,
        sip_call_id: Option<&str>,
        app_session_id: Option<&str>,
    ) -> Option<SbiTarget> {
        if !self.shared.settings.include_sbi {
            return None;
        }
        let call = match sip_call_id.and_then(|call_id| self.capture_of(call_id)) {
            Some(call) => call,
            None => {
                let app_session_id = app_session_id.filter(|id| !id.is_empty())?;
                if self.shared.sbi.is_empty() {
                    return None;
                }
                self.shared.sbi.get(app_session_id)?
            }
        };
        if call.stopped.load(Ordering::Acquire) {
            return None;
        }
        Some(SbiTarget(call))
    }

    /// Queue one exchange for `target`'s file. Never blocks.
    pub fn record_sbi(&self, target: &SbiTarget, exchange: Exchange) {
        let call = &target.0;
        if call.stopped.load(Ordering::Acquire) {
            return;
        }
        let queued = self.send_data(Command::Sbi {
            call_id: call.id,
            exchange: Box::new(exchange),
        });
        if !queued {
            call.dropped.fetch_add(1, Ordering::Relaxed);
            self.note_dropped();
        }
    }

    /// SBI app sessions bound to an open capture, for the leak tests.
    pub fn sbi_bindings(&self) -> usize {
        self.shared.sbi.len()
    }
}

/// Remove every binding of `call`, which is closing; later binds are refused.
pub(super) fn unbind(shared: &Shared, call: &Arc<CallPcap>) {
    let Some(bindings) = lock(call).take() else {
        return;
    };
    for binding in bindings {
        match binding {
            Binding::Diameter(key) => shared.diameter.unbind(&key, call),
            Binding::Sbi(key) => shared.sbi.unbind(&key, call),
        }
    }
}

fn lock(call: &CallPcap) -> std::sync::MutexGuard<'_, Option<Vec<Binding>>> {
    match call.bindings.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}
