"""Test proxy script for the pcap spool e2e rig (see b2bua_route.py for the env knobs)."""
import os

from siphon import proxy, rtpengine, log

MODE = os.environ.get("PCAP_E2E_CAPTURE", "")
MEDIA = os.environ.get("PCAP_E2E_MEDIA", "") == "1"
PROFILE = os.environ.get("PCAP_E2E_PROFILE") or "rtp_passthrough"


def decide(request):
    if MODE == "on":
        request.capture()
    elif MODE == "off":
        request.capture(False)
    elif MODE == "media":
        request.capture(media=True)
    elif MODE == "nomedia":
        request.capture(media=False)
    elif MODE == "full":
        request.capture(media=True, payload={"audio": "full"})
    elif MODE == "decline":
        request.capture(media=True)


@proxy.on_request
async def route(request):
    if request.in_dialog:
        if request.method == "BYE" and MEDIA:
            await rtpengine.delete(request)
        request.loose_route()
        request.relay()
        return
    if request.method == "INVITE":
        decide(request)
        if MEDIA and request.body:
            await rtpengine.offer(request, profile=PROFILE)
        if MODE == "decline":
            request.capture(False)
    request.record_route()
    request.relay()


@proxy.on_reply
async def reply_route(request, reply):
    if MEDIA and 200 <= reply.status_code < 300 and reply.has_body("application/sdp"):
        await rtpengine.answer(reply, profile=PROFILE)
    reply.relay()


@proxy.on_cancel
async def cancel_route(request):
    if MEDIA:
        await rtpengine.delete(request)
