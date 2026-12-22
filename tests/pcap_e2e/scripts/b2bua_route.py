"""Test B2BUA script for the pcap spool e2e rig.

Behaviour comes from environment variables the rig sets per siphon process:
  PCAP_E2E_CAPTURE  unset | on | off | media | nomedia | full | decline
  PCAP_E2E_MEDIA    1 -> anchor media through the engine (offer/answer/delete)
  PCAP_E2E_GATEWAY  unset | name of a gateway group (routes via it)
  PCAP_E2E_DIAMETER 1 -> reserve credit (Ro) and open an Rx session for the
                    call before dialing; the Rx AAR names the call (call_id=)
  PCAP_E2E_SBI      1 -> Nbsf lookup and an Npcf app session for the call
                    (sip_call_id=), updated at answer and deleted at BYE; the
                    rig's PCF names the session after the UE address, so no
                    state is kept here
An INFO body of capture_start / capture_start_media / capture_stop drives the
mid-call verbs.
"""
import os

from siphon import b2bua, diameter, rtpengine, sbi, log

MODE = os.environ.get("PCAP_E2E_CAPTURE", "")
MEDIA = os.environ.get("PCAP_E2E_MEDIA", "") == "1"
PROFILE = os.environ.get("PCAP_E2E_PROFILE") or "rtp_passthrough"
DIAMETER = os.environ.get("PCAP_E2E_DIAMETER", "") == "1"
SBI = os.environ.get("PCAP_E2E_SBI", "") == "1"
SBI_UE = "192.0.2.1"
SBI_PCF = os.environ.get("PCAP_E2E_SBI_PCF", "")
AUDIO = [{"number": 1, "media_type": "audio", "flows": [{"number": 1, "descriptions": [
    "permit out 17 from 192.0.2.1 to 198.51.100.1", "permit in 17 from 198.51.100.1 to 192.0.2.1"]}]}]


def app_session_uri():
    return f"{SBI_PCF}/npcf-policyauthorization/v1/app-sessions/ue-{SBI_UE}"


def decide(call):
    if MODE == "on":
        call.capture()
    elif MODE == "off":
        call.capture(False)
    elif MODE == "media":
        call.capture(media=True)
    elif MODE == "nomedia":
        call.capture(media=False)
    elif MODE == "full":
        call.capture(media=True, payload={"audio": "full"})
    elif MODE == "decline":
        call.capture(media=True)


@b2bua.on_invite
async def on_invite(call):
    decide(call)
    if DIAMETER:
        credit = await call.ro_authorize()
        log.info(f"pcap-e2e Ro {credit}")
        qos = await diameter.rx_aar(framed_ip="192.0.2.1", call_id=call.call_id)
        log.info(f"pcap-e2e Rx {qos}")
    if SBI:
        binding = await sbi.discover_pcf_binding(ue_ipv4=SBI_UE, sip_call_id=call.call_id)
        created = await sbi.create_session(sip_call_id=call.call_id, ue_ipv4=SBI_UE, media_components=AUDIO,
                                           events=["SUCCESSFUL_RESOURCES_ALLOCATION"],
                                           pcf_uri=(binding or {}).get("pcf_uri"))
        log.info(f"pcap-e2e SBI binding {binding} session {created}")
    if MEDIA:
        await rtpengine.offer(call, profile=PROFILE)
    if MODE == "decline":
        # the offer carried the media request; now say no
        call.capture(False)
    fork = os.environ.get("PCAP_E2E_FORK", "")
    if fork:
        call.fork([str(call.ruri), os.environ["PCAP_E2E_UAS2"]], strategy=fork, timeout=10)
    else:
        call.dial(str(call.ruri))


@b2bua.on_answer
async def on_answer(call, reply):
    if SBI:
        updated = await sbi.update_session(app_session_uri(), media_components=AUDIO)
        log.info(f"pcap-e2e SBI update {updated}")
    if DIAMETER:
        # the terminating side's QoS, named by the B-leg's own Call-ID
        qos = await diameter.rx_aar(framed_ip="192.0.2.2", call_id=reply.call_id)
        log.info(f"pcap-e2e Rx B-leg {qos}")
    if MEDIA:
        await rtpengine.answer(reply, profile=PROFILE, call=call)


@b2bua.on_failure
async def on_failure(call, code, reason):
    if MEDIA:
        await rtpengine.delete(call)
    call.reject(code, reason)


@b2bua.on_bye
async def on_bye(call, initiator):
    if SBI:
        deleted = await sbi.delete_session(app_session_uri())
        log.info(f"pcap-e2e SBI delete {deleted}")
    if MEDIA:
        await rtpengine.delete(call)
    call.terminate()


@b2bua.on_cancel
async def on_cancel(call):
    if MEDIA:
        await rtpengine.delete(call)


@b2bua.on_info
def on_info(call, request):
    body = request.body
    if isinstance(body, bytes):
        body = body.decode("utf-8", "replace")
    body = (body or "").strip()
    log.info(f"pcap-e2e INFO {body}")
    if body == "capture_start":
        call.capture_start(media=False)
    elif body == "capture_start_media":
        call.capture_start(media=True)
    elif body == "capture_stop":
        call.capture_stop()
    request.reply(200, "OK")


@sbi.on_event
def on_pcf_event(document):
    log.info(f"pcap-e2e SBI event {document.get('evNotifs')}")


@diameter.on_request("RAR")
def on_reauth(request):
    # The PCRF's report on the Rx session (successful resources allocation).
    return request.answer(2001)
