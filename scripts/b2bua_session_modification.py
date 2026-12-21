"""B2BUA script for the barred-session-modification SIPp test
(scripts/b2bua_session_modification_test.sh).

`on_invite` dials the callee, a member of a gateway group that bars session
modification. Nothing else: the bar is siphon's, not the script's.
"""

import os

from siphon import b2bua, proxy

TARGET = os.environ.get("BARRED_TARGET", "sip:bob@127.0.0.2:5074")


@proxy.on_request("OPTIONS")
def health(request):
    request.reply(200, "OK")


@b2bua.on_invite
def route(call):
    call.dial(TARGET)
