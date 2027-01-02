"""
B2BUA relaying a call whose callee switches it to T.38 fax.

The call is anchored on the siphon-rtp backend and bridged: two legs, media
relayed. The callee then re-INVITEs with the T.30 switchover shape (one
`m=image udptl t38` stream, no audio). siphon must carry that re-offer to the
caller as a re-offer of the same media session, so the engine anchors the
image stream on an endpoint of its own on each leg, and never as a fresh offer
that would tear the call's media down.

No fax is armed here: on a relayed call the engine relays UDPTL transparently
and siphon only owns the signalling.
"""
import os

from siphon import b2bua, rtpengine, log

CALLEE = os.environ.get("FAX_CALLEE", "sip:bob@172.20.1.22:5060")


@b2bua.on_invite
async def new_call(call):
    await rtpengine.offer(call)
    call.dial(CALLEE, timeout=30)


@b2bua.on_answer
async def answered(call, reply):
    await rtpengine.answer(reply, call=call)
    log.info(f"anchored call {call.call_id}")


@b2bua.on_bye
async def on_bye(call, initiator):
    await rtpengine.delete(call)
