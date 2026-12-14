//! A test's code to run once, on this thread, at the point where a response
//! for the caller is decided but not yet sent: past a proxy's reply handler
//! before the server transaction sees it, and between a B2BUA deciding a
//! provisional for its caller and sending it. That is where a final response
//! handled on another worker could overtake it.

thread_local! {
    static HOOK: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

/// Run `hook` the next time a response for the caller on this thread reaches
/// that point.
pub(super) fn arm(hook: Box<dyn FnOnce()>) {
    HOOK.with(|slot| *slot.borrow_mut() = Some(hook));
}

/// Run the armed hook, if any, once.
pub(super) fn run() {
    if let Some(hook) = HOOK.with(|slot| slot.borrow_mut().take()) {
        hook();
    }
}
