//! A call's affinity binds to the instance that took its first command, even
//! when another call is sent to another instance while that command is
//! awaited.

use std::sync::Arc;
use std::time::Duration;

use super::SiphonRtpClientSet;
use crate::rtpengine::profile::NgFlags;
use crate::rtpengine::test_native_engine::NativeTestEngine;

const OFFER: &[u8] = concat!(
    "v=0\r\n",
    "o=- 1 1 IN IP4 192.0.2.1\r\n",
    "s=-\r\n",
    "c=IN IP4 192.0.2.1\r\n",
    "t=0 0\r\n",
    "m=audio 49170 RTP/AVP 0\r\n",
)
.as_bytes();

fn two_instances(first: &NativeTestEngine, second: &NativeTestEngine) -> Arc<SiphonRtpClientSet> {
    let (event_tx, _event_rx) = tokio::sync::mpsc::channel(16);
    SiphonRtpClientSet::new(
        vec![(first.address(), 2000, 1), (second.address(), 2000, 1)],
        None,
        5_000,
        event_tx,
    )
    .expect("a set")
}

/// Waits until `engine` has been sent the command `name` for `call_id`.
async fn sent(engine: &NativeTestEngine, name: &str, call_id: &str) {
    tokio::time::timeout(Duration::from_secs(5), async {
        while !engine
            .commands(name)
            .iter()
            .any(|command| command.call_id == call_id)
        {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the engine was sent the command");
}

fn answered(engine: &NativeTestEngine, call_id: &str) -> bool {
    engine
        .commands("answer")
        .iter()
        .any(|command| command.call_id == call_id)
}

#[tokio::test]
async fn an_offer_awaited_while_another_call_is_offered_keeps_its_instance() {
    let first = NativeTestEngine::start().await;
    let second = NativeTestEngine::start().await;
    let set = two_instances(&first, &second);
    let flags = NgFlags::default();

    // The first call's offer goes to the first instance and waits there.
    first.hold_answers();
    let held = {
        let set = Arc::clone(&set);
        let flags = flags.clone();
        tokio::spawn(async move { set.offer("held-call", "caller", OFFER, &flags).await })
    };
    sent(&first, "offer", "held-call").await;

    // Meanwhile another call's offer goes to the second instance and completes.
    set.offer("quick-call", "caller", OFFER, &flags)
        .await
        .expect("the second call offered");
    assert!(second.holds("quick-call"));

    first.release_answers();
    held.await
        .expect("the offer task")
        .expect("the first call offered");
    assert!(first.holds("held-call"));

    // Each call's later commands reach the instance that took its offer.
    let _ = set
        .answer("held-call", "caller", "callee", OFFER, &flags)
        .await;
    let _ = set
        .answer("quick-call", "caller", "callee", OFFER, &flags)
        .await;
    assert!(
        answered(&first, "held-call"),
        "the held call's answer went to the instance that took its offer"
    );
    assert!(!answered(&second, "held-call"));
    assert!(answered(&second, "quick-call"));
    assert!(!answered(&first, "quick-call"));
}

#[tokio::test]
async fn an_answer_local_awaited_while_another_call_is_offered_keeps_its_instance() {
    let first = NativeTestEngine::start().await;
    let second = NativeTestEngine::start().await;
    let set = two_instances(&first, &second);
    let flags = NgFlags::default();
    let offer = std::str::from_utf8(OFFER).expect("utf-8");

    first.hold_answers();
    let held = {
        let set = Arc::clone(&set);
        let flags = flags.clone();
        tokio::spawn(async move { set.answer_local("held-call", "caller", offer, &flags).await })
    };
    sent(&first, "answer_local", "held-call").await;

    set.offer("quick-call", "caller", OFFER, &flags)
        .await
        .expect("the second call offered");

    first.release_answers();
    held.await
        .expect("the answer_local task")
        .expect("the first call answered locally");

    // A delete names the instance the call is bound to.
    let _ = set.delete("held-call", "caller").await;
    assert!(
        first
            .commands("delete")
            .iter()
            .any(|command| command.call_id == "held-call"),
        "the held call's delete went to the instance that answered it"
    );
    assert!(!second
        .commands("delete")
        .iter()
        .any(|command| command.call_id == "held-call"));
}

#[tokio::test]
async fn the_x3_features_of_a_call_are_the_instance_that_took_its_offer() {
    use crate::rtpengine::siphon_rtp::X3Feature;

    // Only the first instance takes an interception at the offer.
    let first = NativeTestEngine::start_with_x3_at_offer().await;
    let second = NativeTestEngine::start().await;
    let set = two_instances(&first, &second);
    let flags = NgFlags::default();

    first.hold_answers();
    let held = {
        let set = Arc::clone(&set);
        let flags = flags.clone();
        tokio::spawn(async move { set.offer("held-call", "caller", OFFER, &flags).await })
    };
    sent(&first, "offer", "held-call").await;
    set.offer("quick-call", "caller", OFFER, &flags)
        .await
        .expect("the second call offered");
    first.release_answers();
    held.await
        .expect("the offer task")
        .expect("the first call offered");

    // What a call's interception is told about its engine is what the
    // instance holding the call lists.
    let at_offer = X3Feature::AttachAtOffer;
    assert!(
        set.learn_x3_feature(at_offer, "held-call", None)
            .await
            .expect("the held call's engine answers"),
        "the held call is on the instance that lists x3_attach_at_offer"
    );
    assert!(!set
        .learn_x3_feature(at_offer, "quick-call", None)
        .await
        .expect("the quick call's engine answers"));
}
