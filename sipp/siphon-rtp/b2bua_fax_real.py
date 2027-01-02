"""
Fax against a real siphon-rtp 1.16.0: the two ways a call reaches T.38.

* A call to any user but `fax` is anchored and bridged to the callee, which
  then switches it to T.38 with an image-only re-INVITE. siphon carries that
  to the caller as a `reoffer` of the same media session and the engine
  anchors the UDPTL stream on each leg (no fax is armed: the engine relays
  T.38 transparently).
* A call to `fax` is answered by the engine itself, and a fax receiver is
  armed on it with `t38="prefer"` once the caller has ACKed. siphon then
  re-INVITEs the caller with the engine's T.38 offer. A 2xx with an image
  stream is handed back (`fax_t38_answer`) and the engine reports the switch
  as `transport_changed`; this script then hangs the call up, so the caller
  only ever sees a BYE if the switch really happened. A refusal withdraws
  the offer (`fax_t38_cancel`) and the call stays on audio.

No fax payload flows: the rig proves the signalling and the engine's
acceptance of it, not T.30.
"""
import os

from siphon import b2bua, rtpengine, timer, log

CALLEE = os.environ.get("FAX_CALLEE", "sip:bob@172.20.1.32:5060")
# A directory the engine can write in its own container.
FAX_DIRECTORY = os.environ.get("FAX_DIRECTORY", "/var/lib/siphon/recordings")
# Long enough for the caller's ACK to land, so the re-INVITE finds a
# confirmed dialog.
ARM_DELAY_MS = int(os.environ.get("FAX_ARM_DELAY_MS", "500"))


@b2bua.on_invite
async def new_call(call):
    if call.ruri.user == "fax":
        answer = await rtpengine.answer_local(call)
        if answer is None:
            return
        call.answer(200, "OK", body=answer, content_type="application/sdp")
        timer.set(f"fax:{call.call_id}", ARM_DELAY_MS, arm_fax)
        return
    await rtpengine.offer(call)
    call.dial(CALLEE, timeout=30)


async def arm_fax(key):
    sip_call_id = key.split(":", 1)[1]
    name = "".join(character if character.isalnum() else "-" for character in sip_call_id)
    fax_id = await rtpengine.fax_receive(
        sip_call_id, f"{FAX_DIRECTORY}/{name}.tif", t38="prefer"
    )
    log.info(f"fax armed call={sip_call_id} fax_id={fax_id}")


@rtpengine.on_fax
def fax_event(call_id, event, details):
    log.info(
        f"fax event={event} call={call_id} transport={details.get('transport')} "
        f"reason={details.get('reason')}"
    )
    if event == "transport_changed" and details.get("transport") == "t38":
        b2bua.terminate(call_id, "fax switched to T.38")


@b2bua.on_answer
async def answered(call, reply):
    await rtpengine.answer(reply, call=call)


@b2bua.on_bye
async def on_bye(call, initiator):
    await rtpengine.delete(call)
