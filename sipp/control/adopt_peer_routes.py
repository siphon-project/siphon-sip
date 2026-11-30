"""Routing script for the `control-adopt-peer` interop case.

Every INVITE for a case is handed to the control application un-answered, with
the dialled user as `vars.case` (sipp/control/adopt_peer_app.py):

  adopt-peer          — Alice's call, the one Bob REFERs on.
  adopt-peer-consult  — Bob's consultation call to Carol.
"""

from siphon import b2bua, proxy, log

APP = "adopt-peer-app"
CASES = ("adopt-peer", "adopt-peer-consult")
GENEROUS_DEADLINE_MS = 20000


@proxy.on_request("OPTIONS")
def health(request):
    request.reply(200, "OK")


@b2bua.on_invite
def route(call):
    ruri = call.ruri
    user = (ruri.user or "") if ruri is not None else ""
    if user in CASES:
        call.handover(APP, deadline_ms=GENEROUS_DEADLINE_MS, vars={"case": user})
    else:
        log.warn(f"[{call.id}] control-adopt-peer: no case for {user!r}")
        call.reject(404, "Not Found")
