"""
siphon — Python scripting API for SIPhon.

This module is injected into sys.modules by the Rust engine before any user
script runs.  It exposes the decorator-based API that scripts use:

    from siphon import proxy, registrar, b2bua, auth, log, cache
"""
import asyncio as _asyncio
import sys as _sys

# Ensure the registry is available.
import _siphon_registry as _registry


# ---------------------------------------------------------------------------
# Proxy namespace
# ---------------------------------------------------------------------------

def _method_filtered(kind, fn_or_filter):
    """Decorator body shared by the hooks that take an optional method filter.

    Accepts ``@hook``, ``@hook()``, ``@hook("REGISTER")`` and
    ``@hook("INVITE|SUBSCRIBE")``.
    """
    if fn_or_filter is None or callable(fn_or_filter):
        method_filter = None
    elif isinstance(fn_or_filter, str):
        method_filter = fn_or_filter
    else:
        raise TypeError(
            f"{kind} expects a callable or method filter string, "
            f"got {type(fn_or_filter).__name__}"
        )

    def decorator(fn):
        is_async = _asyncio.iscoroutinefunction(fn)
        _registry.register(kind, method_filter, fn, is_async)
        return fn

    if callable(fn_or_filter):
        return decorator(fn_or_filter)
    return decorator


class _ProxyNamespace:
    """Namespace for stateful/stateless proxy event handlers.

    Decorator methods (on_request, on_reply, etc.) are defined here.
    Utility methods (send_request, rate_limit, sanity_check, etc.) live
    on the Rust-backed ``_utils`` attribute, injected at startup.
    ``__getattr__`` delegates unknown attributes to ``_utils`` so that
    ``proxy.send_request(...)`` works transparently.
    """

    def __init__(self):
        # Placeholder for proxy.subscribe_state — replaced at startup by the
        # Rust-backed SubscribeStateNamespace.  Keeps decorator-time access
        # from AttributeError-ing before the Rust namespace is installed.
        self.subscribe_state = _SubscribeStateStub()

    def __getattr__(self, name):
        utils = object.__getattribute__(self, "__dict__").get("_utils")
        if utils is not None:
            return getattr(utils, name)
        raise AttributeError(f"proxy.{name}() not available — proxy utils not initialized")

    def on_request(self, fn_or_filter=None):
        """
        Register a handler for incoming SIP requests.

        Usage:
            @proxy.on_request              # all methods
            @proxy.on_request("REGISTER")  # single method
            @proxy.on_request("INVITE|SUBSCRIBE")  # pipe-separated
        """
        return _method_filtered("proxy.on_request", fn_or_filter)

    @staticmethod
    def on_reply(fn_or_filter=None):
        """
        Register a handler for SIP replies (responses).

        Usage:
            @proxy.on_reply                    # every response
            @proxy.on_reply("REGISTER")        # responses to REGISTER only
            @proxy.on_reply("INVITE|UPDATE")   # pipe-separated

        The filter matches the method of the request the response answers.
        Handlers run in registration order, filtered and unfiltered alike.
        """
        return _method_filtered("proxy.on_reply", fn_or_filter)

    @staticmethod
    def on_failure(fn):
        """
        Register a handler for proxy failure (all branches failed).

        Usage:
            @proxy.on_failure
            def failure_route(request, reply):
                ...
        """
        is_async = _asyncio.iscoroutinefunction(fn)
        _registry.register("proxy.on_failure", None, fn, is_async)
        return fn

    @staticmethod
    def on_cancel(fn):
        """
        Register a handler for a CANCELled INVITE (RFC 3261 §9).

        Fires once, with the original INVITE, when a relayed INVITE is
        CANCELled before any final response — the one teardown that
        neither ``on_reply`` nor ``on_failure`` ever delivers (the proxy
        answers the CANCEL with 487 at the transaction layer and the call
        is gone). Use it to release per-call resources that no BYE will
        ever clear: Diameter Rx / N5 QoS sessions, rtpengine media
        anchors, charging correlation maps.

        It is fire-and-forget cleanup — it does not gate or alter the 487
        sent to the UAC, so there is no ``relay()``/``reply()`` decision.

        Usage:
            @proxy.on_cancel
            async def handle_cancel(request):
                await _release_qos(request.call_id)
                await rtpengine.delete(request)
        """
        is_async = _asyncio.iscoroutinefunction(fn)
        _registry.register("proxy.on_cancel", None, fn, is_async)
        return fn

    @staticmethod
    def on_register_reply(fn):
        """
        Register a handler for REGISTER replies. Shorthand for
        ``@proxy.on_reply("REGISTER")``.

        Usage:
            @proxy.on_register_reply
            def handle_register_reply(request, reply):
                ...
        """
        return _method_filtered("proxy.on_reply", "REGISTER")(fn)


# ---------------------------------------------------------------------------
# B2BUA namespace
# ---------------------------------------------------------------------------

class _B2buaNamespace:
    """Namespace for B2BUA call event handlers."""

    def __init__(self):
        # Replaced at startup by the Rust-backed B2buaControl
        # (set_b2bua_control_singleton / install_siphon_module).  None until
        # then, so terminate() is a graceful no-op in bare-Python contexts.
        self._control = None

    def terminate(self, call_id, reason="Normal Clearing"):
        """Imperatively end a B2BUA call by its SIP Call-ID, sending an in-dialog
        BYE to every leg immediately.

        Unlike ``call.terminate()`` (which only applies when *its own* handler
        returns), this acts now and is keyed by SIP Call-ID against shared Rust
        dialog state — so it works from an out-of-band event callback
        (``@rtpengine.on_dtmf``, ``@rtpengine.on_media_timeout``), a timer, or a
        normal handler, and is cross-worker safe (no reliance on a stashed
        ``call`` object).

        A leg placed with ``b2bua.originate()`` that has not been answered is
        ended with a CANCEL of its INVITE instead (RFC 3261 section 9.1): at
        once if it is ringing, on its first provisional response if it has
        sent none yet, and not at all if the INVITE times out first. The 487
        is ACKed, and an answer that crosses the CANCEL is ACKed and released
        with a BYE. The leg is over for the script when this returns, and no
        handler runs for it (no ``@b2bua.on_failure``, no ``@b2bua.on_answer``
        for a crossing answer).

        Args:
            call_id: the SIP Call-ID of the call to end (e.g. the ``call_id``
                delivered to an ``@rtpengine.on_dtmf`` handler, or the one
                ``b2bua.originate()`` returned).
            reason: free-text hangup reason, carried as an RFC 3326
                ``Reason: Q.850;cause=16`` header on the BYE and into the CDR.
                A CANCEL carries no Reason.

        Returns:
            bool: True if a matching call was found and torn down, False if the
            Call-ID is unknown / already gone (e.g. the caller hung up first).
            Never raises — racing a caller-initiated BYE is a clean no-op.

        Usage:
            @rtpengine.on_dtmf
            def on_ivr_dtmf(call_id, from_tag, digit, duration_ms, volume):
                if digit == "#":
                    b2bua.terminate(call_id)
        """
        control = object.__getattribute__(self, "__dict__").get("_control")
        if control is None:
            return False
        return control.terminate(call_id, reason)

    def originate(
        self,
        to,
        from_uri=None,
        from_display=None,
        to_display=None,
        next_hop=None,
        p_asserted_identity=None,
        privacy=None,
        headers=None,
        sdp=None,
        media=False,
        profile=None,
        ws_uri=None,
        timeout=30,
        body=None,
        content_type=None,
        session_timer=None,
        route=None,
        session_modification=None,
        gateway_group=None,
    ):
        """Place an outbound call siphon owns, with no inbound INVITE behind it.

        The primitive under click-to-dial, callbacks and outbound notification:
        unlike ``call.dial()`` (which builds a B-leg off a call that already
        arrived), this creates a call from nothing.

        **Asynchronous.** It returns as soon as the INVITE is on the wire, with
        the new leg's SIP Call-ID — it does not wait for the callee. Ringing and
        answer arrive through the ordinary handlers: ``@b2bua.on_answer`` fires
        with ``(call, reply)``, ``@b2bua.on_failure`` with ``(call, code,
        reason)``, ``@b2bua.on_bye`` on teardown. Feed the returned Call-ID to
        ``b2bua.terminate()`` / ``b2bua.refer()`` to drive the leg from anywhere.

        Exactly one media plan is required — an INVITE with no offer and no way
        to answer the callee's would connect a call with no audio:

        * ``sdp="v=0..."`` — your own offer, carried verbatim as
          ``application/sdp`` (any backend);
        * ``body=…, content_type=…`` — the same slot with the type spelled out,
          for an INVITE whose offer travels as one part of a ``multipart/*``
          body (RFC 5621 §3) beside a part SIP does not interpret: ISUP on a
          SIP-I trunk, a PIDF-LO location object, an operator-specific document;
        * ``media=True`` — siphon anchors the leg on the configured media
          backend (siphon-rtp), so ``rtpengine.play_media()``, DTMF and the
          WebSocket tee all work against it.

        Whichever spelling, the body must carry an SDP offer — bare
        ``application/sdp``, or a ``multipart/*`` with an ``application/sdp``
        part in it. One that carries none raises, because a callee that reads
        the INVITE as offerless offers in its own 2xx and this plan has nothing
        to answer that with (RFC 3261 §13.2.2.4).

        Args:
            to: called party — the Request-URI and the To URI.
            from_uri: calling identity (From URI). Defaults to siphon's own
                advertised address.
            from_display: From display name.
            to_display: To display name.
            next_hop: route the INVITE here while the R-URI keeps the called
                party's shape (IMS edge / trunk steering).
            p_asserted_identity: ``P-Asserted-Identity`` for a trusted next hop.
            privacy: ``"allowed"`` or ``"restricted"``. Restricted anonymises
                From and asserts ``Privacy: id``, keeping the real identity in
                ``P-Asserted-Identity``.
            headers: dict of extra headers applied last. Dialog-defining headers
                (Via/From/To/Call-ID/CSeq/Contact/…) are ignored — the stack owns
                them.
            sdp: your own SDP offer, carried as ``application/sdp``.
            media: True to have siphon anchor the leg on the media backend.
            profile: media profile for ``media=True`` (default
                ``"rtp_passthrough"``).
            ws_uri: per-call WebSocket bridge URI for ``media=True``.
            timeout: ring timeout in seconds; the call is CANCELled when it
                elapses. 0 disables it.
            body: the INVITE body, ``str`` or ``bytes`` — the offer itself, or a
                multipart carrying it. Mutually exclusive with ``sdp``.
            content_type: Content-Type for ``body`` (e.g.
                ``"multipart/mixed;boundary=…"``). Defaults to
                ``"application/sdp"``, which makes ``body`` identical to ``sdp``.
            session_timer: the RFC 4028 session timer to run on the call, a dict
                with ``expires``, ``min_se`` and ``refresher``, or ``"off"`` for
                none on either leg; ``None`` runs the configured one, if any.
            route: a pre-loaded route set (RFC 3261 §8.1.2), e.g.
                ``["<sip:orig@scscf.example.com;lr>"]``: the INVITE's Route
                headers, also on its CANCEL and the ACK of a failure. With no
                ``next_hop`` the INVITE goes to the topmost entry.
            session_modification: ``"barred"`` for a callee that fails the call
                on any re-INVITE or UPDATE: siphon sends it none and runs no
                session timer toward it. ``"allowed"`` permits them; ``None``
                lets the gateway group the leg faces decide.
            gateway_group: send the call through this configured gateway
                group: a member of it is the next hop while ``to`` stays the
                Request-URI, and a 401/407 is answered with that group's
                credentials alone. Not with ``next_hop``.

        Returns:
            str: the new leg's SIP Call-ID.

        Raises:
            ValueError: the URIs do not parse, no route exists, the media plan
                is not one the configured backend can serve, the body carries no
                offer, ``gateway_group`` names no configured group or one with
                every member down, or the B2BUA is not running. Never a silent None for a
                call that was never placed.

        Usage:
            @timer.every(seconds=60)
            def reminders():
                for number in due_numbers():
                    b2bua.originate(
                        to=f"sip:{number}@carrier.example",
                        from_uri="sip:+14035550100@siphon.example",
                        media=True,
                    )
        """
        control = object.__getattribute__(self, "__dict__").get("_control")
        if control is None:
            raise ValueError("b2bua.originate requires a running siphon B2BUA")
        return control.originate(
            to,
            from_uri=from_uri,
            from_display=from_display,
            to_display=to_display,
            next_hop=next_hop,
            p_asserted_identity=p_asserted_identity,
            privacy=privacy,
            headers=headers,
            sdp=sdp,
            media=media,
            profile=profile,
            ws_uri=ws_uri,
            timeout=timeout,
            body=body,
            content_type=content_type,
            session_timer=session_timer,
            route=route if route is not None else [],
            session_modification=session_modification,
            gateway_group=gateway_group,
        )

    def bridge(self, call_id, with_call_id, on_peer_hangup="hangup"):
        """Join two answered calls siphon owns, so the two parties hear each other.

        The primitive under callback-and-connect and attended hand-off: every
        other B2BUA verb acts on one call, this one joins two. Both legs are
        named by SIP Call-ID, so it works from an event callback or a timer
        where no ``call`` object exists.

        Awaitable. It resolves once the media has been re-pointed and the first
        re-INVITE is on the wire — the same contract ``b2bua.originate`` has. A
        bridge is two RFC 3261 §14 re-INVITEs across two dialogs; whether the
        far ends accept them is a far-end outcome, delivered on the control
        rail as ``ChannelBridged`` / ``BridgeFailed``.

        Args:
            call_id: SIP Call-ID of the leg that keeps its media anchor — its
                ports, and anything attached to them, survive the bridge.
            with_call_id: SIP Call-ID of the leg joined to it. Its own media
                session is deleted; it becomes the second party on the first's.
            on_peer_hangup: what happens to the survivor when one party leaves.
                ``"hangup"`` (default) tears it down too; ``"hold"`` keeps it
                up and held so it can be bridged to somebody else.

        Returns:
            bool: True once the bridge has been accepted and put in motion.

        Raises:
            ValueError: a leg is unknown, has not answered, is already bridged,
                has a re-INVITE outstanding, carries no media description, or
                the media backend cannot express the bridge. The message is
                prefixed with the stable cause token (``not_found``,
                ``invalid_state``, ``bad_request``, ``unsupported_verb``,
                ``unavailable``) — never a hollow success.

        Usage:
            @b2bua.on_answer
            async def connect(call):
                callee = b2bua.originate(to="sip:+15550142@example.com",
                                         media=True)
                await b2bua.bridge(call.call_id, callee)
        """
        control = object.__getattribute__(self, "__dict__").get("_control")
        if control is None:
            raise ValueError("b2bua.bridge requires a running siphon B2BUA")
        return control.bridge(call_id, with_call_id, on_peer_hangup)

    def unbridge(self, call_id, reason="unbridged"):
        """Break a bridge, leaving both legs answered, owned and held.

        Each leg falls back to exactly the state a freshly answered, unbridged
        leg is in — siphon re-offers it ``a=sendonly`` (RFC 3264 §8.4; RFC 6337
        §3.1 prefers that to ``c=0.0.0.0``), so the endpoint stops sending and
        hears nothing. Neither leg is hung up: that would make ``unbridge``
        indistinguishable from two ``terminate`` calls. A later ``bridge``
        re-offers ``sendrecv``.

        Awaitable.

        Args:
            call_id: SIP Call-ID of either leg of the bridge.
            reason: carried on the control-plane ``ChannelUnbridged`` event.

        Returns:
            bool: True once both legs have been held and the bridge dropped.

        Raises:
            ValueError: the leg is unknown, is not bridged, or its bridge is
                still forming. The message carries the same stable cause token
                as :meth:`bridge`.
        """
        control = object.__getattribute__(self, "__dict__").get("_control")
        if control is None:
            raise ValueError("b2bua.unbridge requires a running siphon B2BUA")
        return control.unbridge(call_id, reason)

    def refer(self, call_id, target, replaces=None):
        """Imperatively send an outbound REFER on a live B2BUA call by SIP Call-ID.

        Refers the A-leg (the caller / IVR-connected party) to ``target``.
        ``replaces`` is an attended-transfer Replaces dict (keys ``call_id`` /
        ``from_tag`` / ``to_tag``, optional ``early_only``) or ``None`` for a
        blind transfer. Like ``b2bua.terminate``, this acts now and works from an
        out-of-band event callback (``@rtpengine.on_dtmf``), a timer, or a normal
        handler — where the deferred ``call.refer()`` is a silent no-op.

        Args:
            call_id: the SIP Call-ID of the call to transfer.
            target: the Refer-To URI the connected party should contact.
            replaces: attended-transfer Replaces dict, or None for a blind
                transfer.

        Returns:
            bool: True if a matching call was found and the REFER emitted, False
            if the Call-ID is unknown / already gone. Never raises (except on a
            malformed ``replaces`` dict).

        Usage:
            @rtpengine.on_dtmf
            def on_ivr_dtmf(call_id, from_tag, digit, duration_ms, volume):
                if digit == "1":
                    b2bua.refer(call_id, "sip:+15550142@example.com")
        """
        control = object.__getattribute__(self, "__dict__").get("_control")
        if control is None:
            return False
        return control.refer(call_id, target, replaces)

    def adopt_replaced(self, call, conference_id, role="talker", on_owner_leave="end",
                       on_last_leave="keep", dtmf=None):
        """Merge the call a REFER's ``Replaces`` names into a conference room
        on this node (RFC 4579 §5.5, a handset's "merge").

        Called from ``@b2bua.on_refer`` on the conference dialog, after
        ``call.accept_refer(mode="script")``. The named dialog is the
        referrer's own leg of a call this node holds (caller or callee leg).
        The call's *other* leg, the far party, is seated in ``conference_id``
        in place (siphon-rtp ``conference_seat``): no SIP goes to that party,
        its media keeps the same ports and the same session. The named leg is
        then sent a BYE with ``Reason: SIP;cause=200;text="Merged into
        conference"`` (RFC 3891).

        The adopted call stays a call: its Ro session, maximum duration,
        session timer and CDR carry on, with the far party as its one SIP leg.
        A re-INVITE or UPDATE from the far party is answered against the
        session in force (``@b2bua.on_reoffer`` sees it first); its BYE, a
        credit or duration teardown, or the seat going silent ends it through
        the normal path, which takes the seat out of the room.

        Before anything is touched siphon checks the dialog belongs to the
        referrer: the same ``auth_user`` when both legs carry one, else the
        same connection on a stream transport, else the same source address
        and the same user. ``call.refer_replaces_call`` shows the facts
        compared, so a script can refuse more; it cannot accept what siphon
        refuses.

        Args:
            call: the ``Call`` of the ``@b2bua.on_refer`` handler.
            conference_id: the room to seat the far party in.
            role: ``"talker"`` (default), ``"listener"`` or ``"muted"``.
            on_owner_leave: ``"end"`` (default) tears the adopted call down
                with a BYE (``Reason: Q.850;cause=16``) when the conference
                dialog that adopted it ends; ``"keep"`` leaves it in the room.
            on_last_leave: ``"keep"`` (default) leaves the conference dialog
                alone. ``"end_owner"`` ends it, with a BYE carrying
                ``Reason: Q.850;cause=16`` through the normal teardown (its CDR
                and charging close), when the last call adopted under it has
                left the room and no seat but the dialog's own remains: a
                conference of one is over. Held by siphon, not the script, so
                it survives a reload. Any other value raises ``ValueError``.
            dtmf: ``None`` or ``"events"`` (default): the adopted party's
                RFC 4733 digits stay ``@rtpengine.on_dtmf`` events.
                ``"forward"`` has the room regenerate them toward the other
                seats; an engine without ``conference_dtmf`` refuses it (501).
                Anything else raises ``ValueError``.

        Returns:
            int (awaitable): the status for ``b2bua.complete_refer``: ``200``;
            ``481`` no confirmed dialog here matches (or no ``Replaces``);
            ``403`` the dialog is not the referrer's; ``488`` the engine or
            the call's state refused the seat; ``501`` the media backend is
            not siphon-rtp or the engine lacks ``conference_seat``. A refusal
            leaves the named call untouched.

        Raises:
            ValueError: outside ``@b2bua.on_refer``, an empty
                ``conference_id``, or an unknown ``role`` / ``on_owner_leave``.

        Usage:
            @b2bua.on_refer
            async def on_refer(call):
                call.accept_refer(mode="script")
                status = await b2bua.adopt_replaced(call, room_of(call))
                b2bua.complete_refer(call.call_id, status)
        """
        control = object.__getattribute__(self, "__dict__").get("_control")
        if control is None:
            raise ValueError("b2bua.adopt_replaced requires a running siphon B2BUA")
        return control.adopt_replaced(call, conference_id, role, on_owner_leave, on_last_leave, dtmf)

    def conference_roster(self, conference_id):
        """The seats currently in a conference room, from siphon's own state.

        A list of dicts, in the order the seats were taken, one per seat:

        * ``call_id``: the SIP Call-ID of the dialog with the seated party.
        * ``from_tag``: the seat's From-tag (what ``@rtpengine.on_active_speaker``
          names it by).
        * ``party_uri``: the seated party's own URI, or ``None``.
        * ``role``: ``"talker"``, ``"listener"``, ``"muted"``, ``"whisper"`` or
          ``"monitor"``.
        * ``joined_at``: unix seconds, a float.
        * ``kind``: ``"joined"`` for a seat taken with ``rtpengine.conference_join``
          / ``conference_answer``, ``"adopted"`` for one ``adopt_replaced`` made.
        * ``owner_call_id``: the SIP Call-ID of the conference dialog that adopted
          the call, ``None`` for a joined seat.

        An empty list for a room nobody is seated in. Nothing here is the
        script's: it reads the same after a reload, so a stateless script can
        build a conference-info body (RFC 4575) from it at any time.

        Usage:
            users = [seat["party_uri"] for seat in b2bua.conference_roster(room)]
        """
        control = object.__getattribute__(self, "__dict__").get("_control")
        if control is None:
            return []
        return control.conference_roster(conference_id)

    def complete_refer(self, call_id, code, reason=None):
        """Report how a REFER the script accepted with
        ``call.accept_refer(mode="script")`` went, ending its implicit
        subscription: a NOTIFY whose ``message/sipfrag`` body is the status line
        of ``code`` (RFC 3515 §2.4.5), with ``Subscription-State: terminated``.
        A 2xx tells the referrer it succeeded, anything else that it failed.

        Args:
            call_id: the SIP Call-ID of the dialog the REFER came in
                (``call.call_id`` in ``@b2bua.on_refer``).
            code: the final status to report, 200-699.
            reason: the reason phrase; the usual one for ``code`` when omitted.

        Returns:
            bool: True once the NOTIFY is sent. False when no REFER on that call
            is awaiting its report (already reported, its deadline passed and
            siphon reported 503 for it, or the referrer hung up).

        Usage:
            @b2bua.on_refer
            async def on_refer(call):
                call.accept_refer(mode="script")
                code = await add_to_conference(call.refer_to)
                b2bua.complete_refer(call.call_id, code)
        """
        control = object.__getattribute__(self, "__dict__").get("_control")
        if control is None:
            return False
        return control.complete_refer(call_id, code, reason)

    def send_info(self, call_id, body=None, content_type=None, headers=None,
                  timeout_ms=5000, leg="caller", with_body=False):
        """Send an INFO (RFC 6086) in the caller's dialog of a call (on a call
        siphon answered itself, its only dialog), or with ``leg="callee"`` in
        the answered callee's, with ``body`` (str or bytes)
        of ``content_type`` and any extra ``headers`` (a dict; the headers
        that place a request in its dialog are siphon's and refused). The CSeq
        is the dialog's, the request goes to the remote target through the
        route set, and on UDP it is retransmitted until answered.

        Returns:
            An awaitable of the final status code (int), or with
            ``with_body=True`` of ``(status, body bytes, content_type)``, or
            ``None`` when none arrives within ``timeout_ms``.

        Raises:
            ValueError: the call is unknown (``not_found``), a header may not
                be set (``bad_request``), or the call has no dialog yet
                (``invalid_state``).

        Usage:
            status = await b2bua.send_info(call.call_id, body,
                                           "application/example+xml")
        """
        control = object.__getattribute__(self, "__dict__").get("_control")
        if control is None:
            raise ValueError("b2bua.send_info(): not_found: no B2BUA running")
        return control.send_info(call_id, body, content_type, headers, timeout_ms, leg,
                                 with_body)

    def session_sdp(self, call_id, leg="caller"):
        """The session in force toward one party of a call, by its SIP Call-ID:
        the description siphon last sent the caller, or with ``leg="callee"``
        the answered callee, as text. ``None`` when the call or party is
        unknown or siphon has sent it none. What :meth:`reoffer` sends when
        given no ``sdp``, and what a script edits when it re-offers one
        attribute changed."""
        control = object.__getattribute__(self, "__dict__").get("_control")
        if control is None:
            return None
        return control.session_sdp(call_id, leg)

    def reoffer(self, call_id, sdp=None, leg="caller", timeout_ms=32000,
                body=None, content_type=None, headers=None):
        """Re-offer one party of a call by its SIP Call-ID: a re-INVITE in the
        caller's dialog (on a call siphon answered itself, its only dialog), or
        with ``leg="callee"`` in the answered callee's, carrying ``sdp``, or the
        session in force toward that party when ``sdp`` is ``None``. siphon puts
        its own ``o=`` on ``sdp``; the session in force keeps the ``o=`` it was
        sent with. Either goes out at the dialog's next ``o=`` version
        (RFC 3264 §8). The other party is told nothing.

        For telling a party something about the session it did not ask about:
        RFC 7866's ``a=record`` when a recording starts or stops on its own, or
        a change that is not in the media at all, such as a call's priority,
        carried in ``headers`` and ``body``.

        ``body`` with its ``content_type`` is sent with the offer (RFC 5621
        §3): a single part of any type as the second part of a
        ``multipart/mixed`` body after the SDP; a ``multipart/*`` body without
        an ``application/sdp`` part with the SDP part put first under its own
        boundary. A ``multipart/*`` body with an SDP part, or an
        ``application/sdp`` body, is the offer itself, as ``sdp`` is.

        ``headers`` is added to the re-INVITE, in its order. The headers
        siphon writes on it are refused: ``Via``, ``From``, ``To``,
        ``Call-ID``, ``CSeq``, ``Max-Forwards``, ``Contact``, ``Route``,
        ``Record-Route``, ``Content-Length``, ``Content-Type``, ``Require``,
        ``Supported``, ``Session-Expires``, ``Min-SE``, ``RAck``, ``RSeq`` and
        ``User-Agent``.

        With no ``sdp``, on a call the media engine answered itself, an answer
        that changes the party's media is given to the engine. Otherwise the
        engine is told nothing.

        A ``491`` (RFC 3261 §14.1), from the party or because an INVITE toward
        it was already in progress, is waited out and the re-INVITE sent
        again, up to three times within ``timeout_ms``.

        Returns:
            An awaitable of the final status code (int), ``491`` when the
            glare outlasted the retries or the time left, or ``None`` when no
            final response arrives within ``timeout_ms``.

        Raises:
            ValueError: the call is unknown (``not_found``), the party's
                dialog is not established or was never sent a session
                (``invalid_state``), a header siphon writes, ``body`` without
                ``content_type`` or the reverse, an empty ``body``, an offer
                given both in ``sdp`` and in the body, or a ``multipart/*``
                body without a ``boundary`` or a part delimited by it.
            TypeError: a header name or value that is not a ``str``.

        Usage:
            status = await b2bua.reoffer(call_id, sdp=session + "a=record:off\\r\\n")
            status = await b2bua.reoffer(
                call_id, body=service_info_xml,
                content_type="application/vnd.example.info+xml",
                headers={"Resource-Priority": "example.0"})
        """
        control = object.__getattribute__(self, "__dict__").get("_control")
        if control is None:
            raise ValueError("b2bua.reoffer(): not_found: no B2BUA running")
        return control.reoffer(call_id, sdp, leg, timeout_ms, body, content_type, headers)

    def replace_peer(
        self,
        call_id,
        target,
        next_hop=None,
        replace_a_leg=False,
        profile=None,
        timeout=30,
        gateway_group=None,
    ):
        """Replace one leg of an answered call with a freshly dialed target.

        The transfer siphon already knows how to run, reachable without a remote
        party asking for it: it dials ``target`` as a new leg on the same call,
        re-anchors the surviving party's media onto it, and when the target
        answers promotes it into the surviving pair and BYEs the leg it
        replaced. An IVR that has decided where a caller goes next, a controller
        handing a call from an AI to a human, a supervisor take-over.

        The replaced leg **stays up while the target rings** and is released only
        once the target answers, so the surviving party hears ringback rather
        than silence, and a target that rejects or never answers leaves the
        original call exactly as it was.

        Acts now, so it works from an out-of-band event callback
        (``@rtpengine.on_dtmf``), a timer, or a normal handler.

        Args:
            call_id: SIP Call-ID of the call to act on.
            target: URI to dial as the replacement.
            next_hop: steer egress without reshaping the R-URI, as on
                ``call.dial()``.
            replace_a_leg: False (default) replaces the callee and keeps the
                caller; True does the reverse.
            profile: media profile for the pair this creates. Required when the
                call is anchored with a direction-bound profile — the inherited
                one describes the party that is leaving.
            timeout: seconds to wait for the target to answer. 0 means no ring
                policy, only siphon's guard against a target that never answers.
            gateway_group: send the new leg through this configured gateway
                group, as on ``call.dial()``: a member of it is the next hop and
                the leg answers its challenges as that group's account. Not with
                ``next_hop``.

        Returns:
            bool: True once the INVITE is on the wire. It does not wait for the
            target — the replacement completes later, and ``@b2bua.on_bye``
            fires for the leg that was replaced.

        Raises:
            ValueError: the call is unknown, has not answered, has no peer leg
                to replace, already has a replacement in flight, or the target
                will not route. The message is prefixed with the stable cause
                token (``not_found``, ``invalid_state``, ``bad_request``,
                ``unavailable``).

        Usage:
            @rtpengine.on_dtmf
            def on_ivr_dtmf(call_id, from_tag, digit, duration_ms, volume):
                if digit == "0":
                    b2bua.replace_peer(call_id, "sip:operator@pbx.example",
                                       timeout=45)
        """
        control = object.__getattribute__(self, "__dict__").get("_control")
        if control is None:
            raise ValueError("b2bua.replace_peer requires a running siphon B2BUA")
        return control.replace_peer(
            call_id,
            target,
            next_hop,
            replace_a_leg,
            profile,
            timeout,
            gateway_group=gateway_group,
        )

    @staticmethod
    def on_invite(fn=None, *, request_uri=None):
        r"""Register handler for new INVITE (new call).

        Usage:
            @b2bua.on_invite                          # every new INVITE
            @b2bua.on_invite(request_uri=r"^sip:\+?881")  # only these

        ``request_uri`` is a regular expression (Rust ``regex`` syntax)
        searched for anywhere in the Request-URI as it is serialised, so
        anchor it with ``^`` / ``$`` to match the whole URI. An invalid
        pattern raises ``ValueError`` here.

        With no filter, any ``@b2bua.*`` handler makes every new INVITE a
        B2BUA call. When every ``on_invite`` handler carries a filter, the
        B2BUA takes only the initial INVITEs (no To-tag) a filter matches,
        and runs only the handlers that match (plus any unfiltered ones).
        Every other INVITE takes the proxy path, where ``@proxy.on_request``
        sees it as it would in a script with no B2BUA handlers.
        ``control.inbound`` still takes every INVITE.
        """
        if request_uri is not None:
            if not isinstance(request_uri, str):
                raise TypeError(
                    "b2bua.on_invite(request_uri=...) must be a str, "
                    f"got {type(request_uri).__name__}"
                )
            if not request_uri:
                raise ValueError("b2bua.on_invite(request_uri=...) is empty")
            check = getattr(_registry, "check_request_uri_pattern", None)
            if check is not None:
                check(request_uri)
        metadata = None if request_uri is None else {"request_uri": request_uri}

        def decorator(handler):
            is_async = _asyncio.iscoroutinefunction(handler)
            _registry.register("b2bua.on_invite", None, handler, is_async, metadata)
            return handler

        if fn is None:
            return decorator
        if not callable(fn):
            raise TypeError(
                "b2bua.on_invite expects a handler function; pass a filter as "
                "request_uri=..."
            )
        return decorator(fn)

    @staticmethod
    def on_provisional(fn):
        """Register handler for every provisional response relayed to the caller.

        Called for each 101-199 the callee sends that siphon relays to the
        caller, with or without SDP: a plain ``180 Ringing`` as much as a
        ``183`` with early media. Not for a ``100 Trying``, which is hop by
        hop, nor for a provisional siphon drops (one that arrives after the
        answer, or on a leg that has already ended). Use it to mark the
        response the caller sees, or to note that the callee is being
        alerted.

        ``reply`` is the callee's response. A header set or removed on it
        reaches the caller as the handler left it, as in ``on_answer``; the
        dialog headers stay siphon's. A provisional with SDP goes on to
        ``on_early_media`` afterwards, with the same ``reply``.

        The handler may also decide what the caller is sent of the response:
        ``reply.relay(body=False)`` relays it without its body, and
        ``reply.withhold()`` relays nothing for it. Either way the callee's
        dialog goes on as it would have, and the caller gets the answer in
        the 2xx. A handler that does neither leaves the response relayed as
        it is.

        Usage:
            @b2bua.on_provisional
            def provisional(call, reply):
                if reply.status_code == 180:
                    reply.set_header("Privacy", "id")
        """
        is_async = _asyncio.iscoroutinefunction(fn)
        _registry.register("b2bua.on_provisional", None, fn, is_async)
        return fn

    @staticmethod
    def on_early_media(fn):
        """Register handler for provisional response with SDP (183/180).

        Called when the B-leg sends a provisional response containing SDP
        (early media).  Use this to process the SDP through RTPEngine so
        early media is anchored correctly.  A provisional without SDP runs
        ``on_provisional`` only.

        Usage:
            @b2bua.on_early_media
            async def early_media(call, reply):
                await rtpengine.answer(reply)
        """
        is_async = _asyncio.iscoroutinefunction(fn)
        _registry.register("b2bua.on_early_media", None, fn, is_async)
        return fn

    @staticmethod
    def on_originate_progress(fn):
        """Register handler for the provisional responses of a call the
        script placed with ``b2bua.originate()``.

        Called as ``fn(call_id, code, reason, reply)`` for each 101-199 the
        called party sends on that leg: a ``180 Ringing``, a ``183`` with or
        without SDP. ``call_id`` is the Call-ID ``originate()`` returned,
        ``reply`` the response itself, to read (``reply.get_header()``,
        ``reply.body``): nothing relays it, so changing it does nothing.
        Not called for a ``100 Trying``, which is hop by hop.

        Once per response, in the order they arrive, and before
        ``on_answer``. A provisional sent reliably (RFC 3262) has been
        PRACKed by siphon when the handler runs, and its retransmissions
        run nothing. ``on_provisional`` and ``on_early_media`` are for a
        callee's provisionals relayed to a caller and do not run for these.

        A script that holds a caller while it rings the called party this
        way tells the caller itself:

        Usage:
            @b2bua.on_originate_progress
            def ringing(call_id, code, reason, reply):
                if code == 180:
                    held = waiting.get(call_id)
                    if held is not None:
                        held.progress(180, "Ringing")
        """
        is_async = _asyncio.iscoroutinefunction(fn)
        _registry.register("b2bua.on_originate_progress", None, fn, is_async)
        return fn

    @staticmethod
    def on_answer(fn):
        """Register handler for call answered (200 OK on B leg)."""
        is_async = _asyncio.iscoroutinefunction(fn)
        _registry.register("b2bua.on_answer", None, fn, is_async)
        return fn

    @staticmethod
    def on_failure(fn):
        """Register handler for B leg failure."""
        is_async = _asyncio.iscoroutinefunction(fn)
        _registry.register("b2bua.on_failure", None, fn, is_async)
        return fn

    @staticmethod
    def on_bye(fn):
        """Register handler for BYE (call ended)."""
        is_async = _asyncio.iscoroutinefunction(fn)
        _registry.register("b2bua.on_bye", None, fn, is_async)
        return fn

    @staticmethod
    def on_refer(fn):
        """Register handler for REFER (call transfer, RFC 3515)."""
        is_async = _asyncio.iscoroutinefunction(fn)
        _registry.register("b2bua.on_refer", None, fn, is_async)
        return fn

    @staticmethod
    def on_reoffer(fn):
        """Register handler for an in-dialog offer on a call.

        Called with ``(call, offer)`` when either party sends a re-INVITE or
        an UPDATE (RFC 3311, the early-dialog UPDATE included), before siphon
        relays or answers it: on a bridged call, on a call siphon answered
        itself (``call.answer()`` with the media engine, a conference seat),
        and on a leg the script placed with ``b2bua.originate()``. ``offer`` is a
        ``Reoffer``: ``offer.side`` says who sent it, ``offer.sdp`` is the
        offer, ``offer.request`` the request for its headers, and
        ``offer.kind`` reads it against the session in force (``"hold"``,
        ``"resume"``, ``"refresh"``, ``"change"``).

        The handler decides what happens to it: nothing relays it, as
        without the hook; ``offer.reject(code, reason, body=None,
        content_type=None, headers=None)`` refuses it, with a body and
        headers (``Warning``) that say why; ``offer.answer(sdp=None)``
        answers it here and relays nothing, so the other party can be put on
        an announcement. Every request is answered: a handler that raises (or
        an async one that times out) decides nothing, and the offer is
        relayed.

        Not called for a 491 siphon answers to a crossing offer
        (RFC 3261 §14.1), nor on the legs of a controller bridge
        (``b2bua.bridge()``, a control-plane ``dial`` that bridges), whose
        offers siphon relays between the two calls itself.

        Usage:
            @b2bua.on_reoffer
            def hold(call, offer):
                if offer.kind == "hold":
                    offer.answer()
        """
        is_async = _asyncio.iscoroutinefunction(fn)
        _registry.register("b2bua.on_reoffer", None, fn, is_async)
        return fn

    @staticmethod
    def on_reoffer_answered(fn):
        """Register handler for the final response to an in-dialog offer.

        Called with ``(call, offer)`` once the party that sent a re-INVITE or
        an UPDATE on a bridged call has been sent its final response,
        whoever gave it. ``offer.status_code``, ``offer.answer_sdp`` and
        ``offer.answer_direction`` say how it ended, and
        ``offer.answered_locally`` whether siphon answered it. Purely a
        notification: a raise here changes nothing.

        Usage:
            @b2bua.on_reoffer_answered
            async def held(call, offer):
                # The caller held the callee: replace the caller's audio
                # toward the callee with music on hold.
                if offer.kind == "hold" and offer.side == "a" and offer.status_code == 200:
                    await rtpengine.play_media(call, file="/srv/moh.wav",
                                               repeat="inf", wait=False)
        """
        is_async = _asyncio.iscoroutinefunction(fn)
        _registry.register("b2bua.on_reoffer_answered", None, fn, is_async)
        return fn

    @staticmethod
    def on_conference_change(fn):
        """Register handler for a change of who is seated in a conference room.

        Called as ``fn(conference_id, owner_call_id, change, call_id, roster)``
        once for each seat that comes in (``rtpengine.conference_join`` /
        ``conference_answer``, a successful ``b2bua.adopt_replaced``) and once
        for each seat that goes out, whatever the reason (the call's BYE, a
        credit or duration teardown, ``rtpengine.conference_leave`` or
        ``delete``, a silent seat, the conference dialog ending the calls it
        adopted: one ``"left"`` per seat).

        * ``change`` is ``"joined"`` or ``"left"``.
        * ``call_id`` is the SIP Call-ID of the seat that changed.
        * ``owner_call_id`` is the SIP Call-ID of the conference dialog that
          adopted that seat; for a joined seat, the dialog the adopted seats in
          the room agree on, else ``None``.
        * ``roster`` is the room after the change, the same dicts as
          ``b2bua.conference_roster(conference_id)``.

        Runs off the SIP message path, from siphon's state after the change was
        made, so it fires the same after a script reload. A sync or ``async``
        handler; a raise is logged and counted, and changes nothing.

        Usage:
            @b2bua.on_conference_change
            async def changed(conference_id, owner_call_id, change, call_id, roster):
                for handle in proxy.subscribe_state.for_resource(focus_uri(conference_id), "conference"):
                    await handle.notify(body=conference_info(roster), content_type="application/conference-info+xml")
        """
        is_async = _asyncio.iscoroutinefunction(fn)
        _registry.register("b2bua.on_conference_change", None, fn, is_async)
        return fn

    @staticmethod
    def on_info(fn):
        """Register handler for an in-dialog INFO (RFC 6086) on a call siphon
        answered itself (a call with no far leg, such as one answered with
        ``call.answer()`` on a media engine).

        Called with the Call object and the INFO as a ``Request``: read
        ``request.body`` and ``request.content_type``, and answer it with
        ``request.set_reply_body(body, content_type)`` (optional) and
        ``request.reply(code, reason)``, a final status. Without a handler,
        or when the handler answers nothing, siphon answers a bare
        ``200 OK`` as before. A DTMF payload still reaches
        ``@rtpengine.on_dtmf`` first. A retransmission of the INFO is
        answered with the same response and does not run the handler again.
        On a call with a far leg the handler sees an INFO from either party
        (``request.get_header("Call-ID")`` says whose dialog it came on): one
        it answers is answered here and not relayed, one it leaves is relayed
        to the other party as before.

        Usage:
            @b2bua.on_info
            async def info(call, request):
                if request.content_type == "application/example+xml":
                    request.set_reply_body(b"<ok/>", "application/example+xml")
                    request.reply(200, "OK")
                else:
                    request.reply(415, "Unsupported Media Type")
        """
        is_async = _asyncio.iscoroutinefunction(fn)
        _registry.register("b2bua.on_info", None, fn, is_async)
        return fn

    @staticmethod
    def on_cancel(fn):
        """Register handler for a CANCELled call (RFC 3261 §9).

        Fires once, with the Call object, when an unanswered call
        (Calling/Ringing) is CANCELled — the teardown that ``on_failure``
        (B-leg error) and ``on_bye`` (answered call) never cover. A 2xx
        that wins the CANCEL/answer glare is ACK+BYE'd by the framework
        and never delivers ``on_answer``, so this hook only ever sees a
        genuinely abandoned call. Use it to release per-call resources
        that no BYE will clear: rtpengine media anchors, QoS sessions.

        Usage:
            @b2bua.on_cancel
            async def handle_cancel(call):
                await rtpengine.delete(call)
        """
        is_async = _asyncio.iscoroutinefunction(fn)
        _registry.register("b2bua.on_cancel", None, fn, is_async)
        return fn

    @staticmethod
    def on_route_failure(fn):
        """Register handler for one failed carrier of an LCR sequence.

        Fires once per failed attempt of a ``call.route(...)`` sequential
        failover — including the last one, and for every non-2xx a carrier
        returns (a definitive ``486`` as much as a ``503``) plus a ring
        timeout, reported as ``408``. That is the same set ``call.route_attempts``
        records, so the two can never disagree; filter on ``code`` for
        whatever you count as the carrier's fault.

        Purely a notification: the failover decision is already made by the
        time this runs, and unlike ``@b2bua.on_answer`` raising here does not
        change the call's outcome. Use it to count a carrier out, alert, or
        feed your own health view.

        Usage:
            @b2bua.on_route_failure
            def carrier_failed(call, route, code):
                if code in (408, 503):
                    metrics.counter("carrier_failures_total",
                                    "carrier failures",
                                    labels=["carrier"]).labels(
                                        carrier=route.carrier_id).inc()
        """
        is_async = _asyncio.iscoroutinefunction(fn)
        _registry.register("b2bua.on_route_failure", None, fn, is_async)
        return fn


# ---------------------------------------------------------------------------
# Registrar namespace (stubs — wired to Rust in Phase 4)
# ---------------------------------------------------------------------------

class _RegistrarNamespace:
    """Namespace for registrar operations."""

    def save(self, request, force=False):
        raise NotImplementedError("registrar.save() not yet wired to Rust backend")

    def lookup(self, uri):
        raise NotImplementedError("registrar.lookup() not yet wired to Rust backend")

    def is_registered(self, uri):
        raise NotImplementedError("registrar.is_registered() not yet wired to Rust backend")

    def remove(self, uri):
        raise NotImplementedError("registrar.remove() not yet wired to Rust backend")

    @staticmethod
    def on_change(fn):
        """Register a handler for registration state changes.

        The handler receives (aor, event_type, contacts) where:
          - aor: str — Address of Record (e.g. "sip:alice@example.com")
          - event_type: str — "registered", "refreshed", "deregistered", or "expired"
          - contacts: list[Contact] — current contact bindings

        Usage:
            @registrar.on_change
            def on_reg_change(aor, event_type, contacts):
                ...
        """
        is_async = _asyncio.iscoroutinefunction(fn)
        _registry.register("registrar.on_change", None, fn, is_async)
        return fn


# ---------------------------------------------------------------------------
# Auth namespace (stubs — wired to Rust in Phase 4)
# ---------------------------------------------------------------------------

class _AuthNamespace:
    """Namespace for authentication operations."""

    def require_www_digest(self, request, realm=None):
        raise NotImplementedError("auth.require_www_digest() not yet wired")

    def require_proxy_digest(self, request, realm=None):
        raise NotImplementedError("auth.require_proxy_digest() not yet wired")

    def require_digest(self, request, realm=None):
        """Convenience: same as require_www_digest (backward compat)."""
        return self.require_www_digest(request, realm=realm)

    def verify_digest(self, request, realm=None):
        raise NotImplementedError("auth.verify_digest() not yet wired")


# ---------------------------------------------------------------------------
# Log namespace
# ---------------------------------------------------------------------------

class _LogNamespace:
    """Logging — bridges to Rust tracing."""

    def debug(self, msg):
        print(f"[DEBUG] {msg}")

    def info(self, msg):
        print(f"[INFO] {msg}")

    def warn(self, msg):
        print(f"[WARN] {msg}")

    def error(self, msg):
        print(f"[ERROR] {msg}")


# ---------------------------------------------------------------------------
# Cache namespace (stub)
# ---------------------------------------------------------------------------

class _CacheNamespace:
    """Named cache connections (stub — wired to Redis in later phase)."""

    async def fetch(self, name, key):
        raise NotImplementedError("cache.fetch() not yet wired to Redis backend")


# ---------------------------------------------------------------------------
# RTPEngine namespace (stub — replaced by Rust when media.rtpengine configured)
# ---------------------------------------------------------------------------

class _RtpEngineNamespace:
    """RTPEngine media proxy operations (stub)."""

    async def offer(self, request, profile=None, ws_uri=None, beep_detection=None,
                    beep_cadence_guard_ms=None, ws_sample_rate=None, ws_tee_sample_rate=None,
                    ws_vad_engine=None, ws_vad_min_speech_ms=None):
        raise NotImplementedError("rtpengine.offer() not available — no media.rtpengine in config")

    async def answer(self, reply, profile=None, call=None, ws_uri=None, beep_detection=None,
                     beep_cadence_guard_ms=None, ws_sample_rate=None, ws_tee_sample_rate=None,
                     ws_vad_engine=None, ws_vad_min_speech_ms=None, sdp=None, to_tag=None):
        raise NotImplementedError("rtpengine.answer() not available — no media.rtpengine in config")

    async def delete(self, request):
        raise NotImplementedError("rtpengine.delete() not available — no media.rtpengine in config")

    async def ping(self):
        raise NotImplementedError("rtpengine.ping() not available — no media.rtpengine in config")

    async def subscribe_request(self, call_id, from_tag, to_tag, sdp=None, profile=None):
        raise NotImplementedError("rtpengine.subscribe_request() not available — no media.rtpengine in config")

    async def subscribe_answer(self, call_id, from_tag, to_tag, sdp, profile=None):
        raise NotImplementedError("rtpengine.subscribe_answer() not available — no media.rtpengine in config")

    async def unsubscribe(self, call_id, from_tag, to_tag):
        raise NotImplementedError("rtpengine.unsubscribe() not available — no media.rtpengine in config")

    async def attach_ws_tee(self, target, ws_uri, direction="both", channels=None, sample_rate=None):
        raise NotImplementedError("rtpengine.attach_ws_tee() not available — no media.rtpengine in config")

    async def detach_ws_tee(self, target):
        raise NotImplementedError("rtpengine.detach_ws_tee() not available — no media.rtpengine in config")

    async def attach_ws_bridge(self, target, ws_uri, profile=None, scope=None):
        raise NotImplementedError("rtpengine.attach_ws_bridge() not available — no media.rtpengine in config")

    async def detach_ws_bridge(self, target, scope=None):
        raise NotImplementedError("rtpengine.detach_ws_bridge() not available — no media.rtpengine in config")

    async def attach_ws_split(self, target, ws_uri, sample_rate=None, offerer_profile=None,
                              answerer_profile=None, scope=None):
        raise NotImplementedError("rtpengine.attach_ws_split() not available — no media.rtpengine in config")

    async def detach_ws_split(self, target, scope=None):
        raise NotImplementedError("rtpengine.detach_ws_split() not available — no media.rtpengine in config")

    async def play_overlay(self, target, file=None, blob=None, db_id=None, tone=None, url=None,
                           repeat=None, start_ms=None, duration_ms=None, gain_decibels=None,
                           to_tag=None):
        raise NotImplementedError("rtpengine.play_overlay() not available — no media.rtpengine in config")

    async def set_play_gain(self, target, play_id, gain_decibels, to_tag=None):
        raise NotImplementedError("rtpengine.set_play_gain() not available — no media.rtpengine in config")

    async def conference_join(self, conference_id, call, role="talker", target=None,
                              whisper_target=None, profile=None, dtmf=None):
        raise NotImplementedError("rtpengine.conference_join() not available — no media.rtpengine in config")

    async def conference_leave(self, conference_id, call):
        raise NotImplementedError("rtpengine.conference_leave() not available — no media.rtpengine in config")

    async def conference_route(self, conference_id, call, role, target=None, whisper_target=None,
                               dtmf=None):
        raise NotImplementedError("rtpengine.conference_route() not available — no media.rtpengine in config")

    async def conference_bridge(self, conference_a, conference_b, direction="both"):
        raise NotImplementedError("rtpengine.conference_bridge() not available — no media.rtpengine in config")

    async def conference_play(self, conference_id, file=None, blob=None, tone=None, repeat=None,
                              start_ms=None, duration_ms=None, gain_decibels=None):
        raise NotImplementedError("rtpengine.conference_play() not available — no media.rtpengine in config")

    async def conference_stop_play(self, conference_id, play_id=None):
        raise NotImplementedError("rtpengine.conference_stop_play() not available — no media.rtpengine in config")

    async def conference_set_play_gain(self, conference_id, play_id, gain_decibels):
        raise NotImplementedError("rtpengine.conference_set_play_gain() not available — no media.rtpengine in config")

    def on_dtmf(self, func_or_none=None, *, call_id=None, from_tag=None):
        """Register a handler for inbound DTMF events from rtpengine.

        Usage:
            @rtpengine.on_dtmf
            def handle_any(call_id, from_tag, digit, duration_ms, volume):
                ...

            @rtpengine.on_dtmf(call_id="abc")
            def handle_specific(call_id, from_tag, digit, duration_ms, volume):
                ...
        """
        def decorator(fn):
            is_async = _asyncio.iscoroutinefunction(fn)
            metadata = {"call_id": call_id, "from_tag": from_tag}
            _registry.register("rtpengine.on_dtmf", None, fn, is_async, metadata)
            return fn
        if func_or_none is not None:
            return decorator(func_or_none)
        return decorator

    def on_media_timeout(self, func_or_none=None, *, call_id=None, from_tag=None):
        """Register a handler for media-timeout events from the media engine.

        The engine reaps a call whose media went dead and pushes a media-timeout
        event; the handler releases the per-call state no BYE will now clear
        (Rx/N5 QoS, charging, dialog).

        Usage:
            @rtpengine.on_media_timeout
            def handle_any(call_id, from_tag):
                ...

            @rtpengine.on_media_timeout(call_id="abc")
            def handle_specific(call_id, from_tag):
                ...
        """
        def decorator(fn):
            is_async = _asyncio.iscoroutinefunction(fn)
            metadata = {"call_id": call_id, "from_tag": from_tag}
            _registry.register("rtpengine.on_media_timeout", None, fn, is_async, metadata)
            return fn
        if func_or_none is not None:
            return decorator(func_or_none)
        return decorator

    def on_text(self, func_or_none=None, *, call_id=None, from_tag=None):
        """Register a handler for RFC 4103 real-time text (T.140) increments.

        Fires once per increment the engine recovers on the call's ``m=text``
        stream, carrying the text that packet newly delivered.  Only non-empty
        increments are reported, so the handler firing always means new
        characters arrived.  A ``\ufffd`` in the text marks a gap RED redundancy
        could not repair (RFC 4103 §5.3) — it is left in so a consumer sees
        where loss occurred instead of silently reading a shorter message.

        Requires the call's media profile to set ``text_events``, and the
        ``siphon-rtp`` media backend.

        Usage:
            @rtpengine.on_text
            def handle_any(call_id, from_tag, to_tag, text, direction):
                ...

            @rtpengine.on_text(call_id="abc")
            def handle_specific(call_id, from_tag, to_tag, text, direction):
                ...
        """
        def decorator(fn):
            is_async = _asyncio.iscoroutinefunction(fn)
            metadata = {"call_id": call_id, "from_tag": from_tag}
            _registry.register("rtpengine.on_text", None, fn, is_async, metadata)
            return fn
        if func_or_none is not None:
            return decorator(func_or_none)
        return decorator

    def on_beep(self, func_or_none=None, *, call_id=None, from_tag=None):
        """Register a handler for record-tone ("voicemail beep") events.

        Fires when the engine hears the short tone an answering machine plays
        before it starts recording, on a leg whose media profile set
        ``beep_detection`` — the media half of answering-machine detection.

        Arm it per leg (the profile used toward the callee watches the party
        that might be a machine). Fires once per leg per call; there is no
        mid-call re-arm.

        ``offset_ms`` is the offset of the *tone*, not of the event: the event
        trails it by roughly the profile's ``beep_cadence_guard_ms``.

        Usage:
            @rtpengine.on_beep
            def handle_any(call_id, from_tag, to_tag, frequency_hz, duration_ms, offset_ms):
                ...

            @rtpengine.on_beep(call_id="abc")
            def handle_specific(call_id, from_tag, to_tag, frequency_hz, duration_ms, offset_ms):
                ...
        """
        def decorator(fn):
            is_async = _asyncio.iscoroutinefunction(fn)
            metadata = {"call_id": call_id, "from_tag": from_tag}
            _registry.register("rtpengine.on_beep", None, fn, is_async, metadata)
            return fn
        if func_or_none is not None:
            return decorator(func_or_none)
        return decorator

    def on_media_started(self, func_or_none=None, *, call_id=None, from_tag=None):
        """Register a handler for media-started events.

        Fires when the first packet on one of a call's engine legs clears the
        engine's source gate: media is flowing toward the engine on that leg.
        Once per leg, and not again on a re-latch or a re-offer.

        ``leg`` is ``"near"`` (the offerer's side) or ``"far"`` (the
        answerer's). ``source`` is the latched ``"ip:port"`` and ``signalled``
        the one the SDP gave; they differ behind a NAT, and either is ``None``
        when the engine did not report it. siphon-rtp backend only.

        Usage:
            @rtpengine.on_media_started
            def handle_any(call_id, from_tag, to_tag, leg, source, signalled):
                ...

            @rtpengine.on_media_started(call_id="abc")
            def handle_specific(call_id, from_tag, to_tag, leg, source, signalled):
                ...
        """
        def decorator(fn):
            is_async = _asyncio.iscoroutinefunction(fn)
            metadata = {"call_id": call_id, "from_tag": from_tag}
            _registry.register("rtpengine.on_media_started", None, fn, is_async, metadata)
            return fn
        if func_or_none is not None:
            return decorator(func_or_none)
        return decorator

    def on_active_speaker(self, func_or_none=None, *, conference_id=None):
        """Register a handler for a conference room's active-speaker changes.

        Fires when the loudest speaking seat of a room changes, with the room
        and that seat's from-tag, and with ``from_tag=None`` when the floor goes
        silent. siphon-rtp backend only.

        Usage:
            @rtpengine.on_active_speaker
            def handle_any(conference_id, from_tag):
                ...

            @rtpengine.on_active_speaker(conference_id="room-1")
            def handle_one_room(conference_id, from_tag):
                ...
        """
        def decorator(fn):
            is_async = _asyncio.iscoroutinefunction(fn)
            # The room filter rides under `call_id`, where every media-event
            # hook stores its id filter.
            metadata = {"call_id": conference_id, "from_tag": None}
            _registry.register("rtpengine.on_active_speaker", None, fn, is_async, metadata)
            return fn
        if func_or_none is not None:
            return decorator(func_or_none)
        return decorator

    def on_ws_tee_started(self, func_or_none=None, *, call_id=None, from_tag=None):
        """Register a handler for WebSocket tee started events.

        Fires once the engine has dialled the tee's server and audio is
        flowing; ``stream_id`` correlates this event with the media stream.

        Usage:
            @rtpengine.on_ws_tee_started
            def handle_any(call_id, from_tag, stream_id, ws_uri, direction, channels, sample_rate):
                ...

            @rtpengine.on_ws_tee_started(call_id="abc")
            def handle_specific(call_id, from_tag, stream_id, ws_uri, direction, channels, sample_rate):
                ...
        """
        def decorator(fn):
            is_async = _asyncio.iscoroutinefunction(fn)
            metadata = {"call_id": call_id, "from_tag": from_tag}
            _registry.register("rtpengine.on_ws_tee_started", None, fn, is_async, metadata)
            return fn
        if func_or_none is not None:
            return decorator(func_or_none)
        return decorator

    def on_ws_tee_ended(self, func_or_none=None, *, call_id=None, from_tag=None):
        """Register a handler for WebSocket tee ended events.

        Fires exactly once per started tee, including when the *server* ends
        it — any ``reason`` other than ``"detached"`` means the audio stream
        died while the call is still up.

        Usage:
            @rtpengine.on_ws_tee_ended
            def handle_any(call_id, from_tag, stream_id, reason, frames_sent, frames_dropped):
                ...

            @rtpengine.on_ws_tee_ended(call_id="abc")
            def handle_specific(call_id, from_tag, stream_id, reason, frames_sent, frames_dropped):
                ...
        """
        def decorator(fn):
            is_async = _asyncio.iscoroutinefunction(fn)
            metadata = {"call_id": call_id, "from_tag": from_tag}
            _registry.register("rtpengine.on_ws_tee_ended", None, fn, is_async, metadata)
            return fn
        if func_or_none is not None:
            return decorator(func_or_none)
        return decorator

    def on_ws_bridge_started(self, func_or_none=None, *, call_id=None, from_tag=None):
        """Register a handler for WebSocket takeover bridge started events.

        Fires once the engine has dialled the bridge's server and the leg's far
        side is that server; ``stream_id`` correlates this event with the media
        stream.

        Usage:
            @rtpengine.on_ws_bridge_started
            def handle_any(call_id, from_tag, stream_id, ws_uri, sample_rate):
                ...

            @rtpengine.on_ws_bridge_started(call_id="abc")
            def handle_specific(call_id, from_tag, stream_id, ws_uri, sample_rate):
                ...
        """
        def decorator(fn):
            is_async = _asyncio.iscoroutinefunction(fn)
            metadata = {"call_id": call_id, "from_tag": from_tag}
            _registry.register("rtpengine.on_ws_bridge_started", None, fn, is_async, metadata)
            return fn
        if func_or_none is not None:
            return decorator(func_or_none)
        return decorator

    def on_ws_bridge_ended(self, func_or_none=None, *, call_id=None, from_tag=None):
        """Register a handler for WebSocket takeover bridge ended events.

        Fires exactly once per started bridge. ``reason`` is one of
        ``detached``, ``server_closed``, ``server_stopped``, ``call_ended`` or
        ``transport_error``; anything but ``detached`` and ``call_ended`` leaves
        a live call with no media far side.

        Usage:
            @rtpengine.on_ws_bridge_ended
            def handle_any(call_id, from_tag, stream_id, reason):
                ...

            @rtpengine.on_ws_bridge_ended(call_id="abc")
            def handle_specific(call_id, from_tag, stream_id, reason):
                ...
        """
        def decorator(fn):
            is_async = _asyncio.iscoroutinefunction(fn)
            metadata = {"call_id": call_id, "from_tag": from_tag}
            _registry.register("rtpengine.on_ws_bridge_ended", None, fn, is_async, metadata)
            return fn
        if func_or_none is not None:
            return decorator(func_or_none)
        return decorator

    def on_ws_split_started(self, func_or_none=None, *, call_id=None, from_tag=None):
        """Register a handler for split bridge started events.

        Fires once the engine has dialled the split's server and isolated the
        two parties; channel 0 of the stream is the offerer, channel 1 the
        answerer. ``call_id`` is the SIP Call-ID of the offerer's dialog.

        Usage:
            @rtpengine.on_ws_split_started
            def handle_any(call_id, from_tag, stream_id, ws_uri, sample_rate):
                ...

            @rtpengine.on_ws_split_started(call_id="abc")
            def handle_specific(call_id, from_tag, stream_id, ws_uri, sample_rate):
                ...
        """
        def decorator(fn):
            is_async = _asyncio.iscoroutinefunction(fn)
            metadata = {"call_id": call_id, "from_tag": from_tag}
            _registry.register("rtpengine.on_ws_split_started", None, fn, is_async, metadata)
            return fn
        if func_or_none is not None:
            return decorator(func_or_none)
        return decorator

    def on_ws_split_ended(self, func_or_none=None, *, call_id=None, from_tag=None):
        """Register a handler for split bridge ended events.

        Fires exactly once per started split. ``reason`` is one of ``detached``,
        ``ws_closed``, ``ws_stopped``, ``ws_error``, ``call_deleted``,
        ``renegotiated`` or ``restored``. After
        any end but ``detached`` and ``call_deleted`` the call stays isolated
        and silent until the script calls ``rtpengine.detach_ws_split``.

        Usage:
            @rtpengine.on_ws_split_ended
            def handle_any(call_id, from_tag, stream_id, reason):
                ...

            @rtpengine.on_ws_split_ended(call_id="abc")
            def handle_specific(call_id, from_tag, stream_id, reason):
                ...
        """
        def decorator(fn):
            is_async = _asyncio.iscoroutinefunction(fn)
            metadata = {"call_id": call_id, "from_tag": from_tag}
            _registry.register("rtpengine.on_ws_split_ended", None, fn, is_async, metadata)
            return fn
        if func_or_none is not None:
            return decorator(func_or_none)
        return decorator

    def on_recording_finished(self, func_or_none=None, *, call_id=None, from_tag=None):
        """Register a handler for recording finished events.

        Fires once per recording the engine accepted, when its file is closed,
        whoever started it and however it ended. ``call_id`` is the SIP Call-ID
        of the party the recording was on.

        Usage:
            @rtpengine.on_recording_finished
            async def closed(call_id, from_tag, recording_id, path, reason, duration_ms):
                ...

            @rtpengine.on_recording_finished(call_id="abc")
            def closed_one(call_id, from_tag, recording_id, path, reason, duration_ms):
                ...
        """
        def decorator(fn):
            is_async = _asyncio.iscoroutinefunction(fn)
            metadata = {"call_id": call_id, "from_tag": from_tag}
            _registry.register("rtpengine.on_recording_finished", None, fn, is_async, metadata)
            return fn
        if func_or_none is not None:
            return decorator(func_or_none)
        return decorator


    def on_fax(self, func_or_none=None, *, call_id=None):
        """Register a handler for fax events.

        Called with ``(call_id, event, details)``: ``event`` is one of
        ``"detected"``, ``"transport_changed"``, ``"page"``, ``"completed"``
        and ``"failed"``, ``details`` the engine's fields for it.

        Usage:
            @rtpengine.on_fax
            def fax(call_id, event, details):
                ...

            @rtpengine.on_fax(call_id="abc")
            async def one_fax(call_id, event, details):
                ...
        """
        def decorator(fn):
            is_async = _asyncio.iscoroutinefunction(fn)
            metadata = {"call_id": call_id, "from_tag": None}
            _registry.register("rtpengine.on_fax", None, fn, is_async, metadata)
            return fn
        if func_or_none is not None:
            return decorator(func_or_none)
        return decorator

# ---------------------------------------------------------------------------
# Gateway namespace (stub — replaced by Rust when gateway is configured)
# ---------------------------------------------------------------------------

class _GatewayNamespace:
    """Gateway dispatcher operations (stub)."""

    def select(self, group, key=None, attrs=None):
        raise NotImplementedError("gateway.select() not available — no gateway in config")

    def list(self, group):
        raise NotImplementedError("gateway.list() not available — no gateway in config")

    def groups(self):
        raise NotImplementedError("gateway.groups() not available — no gateway in config")

    def add_group(self, name, destinations, algorithm="weighted"):
        raise NotImplementedError("gateway.add_group() not available — no gateway in config")

    def remove_group(self, name):
        raise NotImplementedError("gateway.remove_group() not available — no gateway in config")

    def mark_down(self, group, uri):
        raise NotImplementedError("gateway.mark_down() not available — no gateway in config")

    def mark_up(self, group, uri):
        raise NotImplementedError("gateway.mark_up() not available — no gateway in config")

    def status(self, group):
        raise NotImplementedError("gateway.status() not available — no gateway in config")


# ---------------------------------------------------------------------------
# LI namespace (stub — replaced by Rust when lawful_intercept is configured)
# ---------------------------------------------------------------------------

class _LiNamespace:
    """Lawful Intercept operations (stub)."""

    def is_target(self, request):
        raise NotImplementedError("li.is_target() not available — no lawful_intercept in config")

    def intercept(self, request):
        raise NotImplementedError("li.intercept() not available — no lawful_intercept in config")

    def record(self, request):
        raise NotImplementedError("li.record() not available — no lawful_intercept in config")

    def stop_intercept(self, request):
        raise NotImplementedError("li.stop_intercept() not available — no lawful_intercept in config")

    def stop_recording(self, request):
        raise NotImplementedError("li.stop_recording() not available — no lawful_intercept in config")

    @property
    def is_enabled(self):
        return False


# ---------------------------------------------------------------------------
# Registration namespace (stub — replaced by Rust when registrant is configured)
# ---------------------------------------------------------------------------

class _RegistrationNamespace:
    """Outbound registration operations (stub).

    Replaced by the Rust-backed namespace when a ``registrant:`` block is
    configured. NOTE: that replacement happens at server init AFTER the script
    module is first loaded, so calling ``registration.add(...)`` at script
    *top level* always lands on this stub — declare registrations in YAML
    (``registrant.entries``) or call ``registration.add`` from a runtime
    handler/timer instead.
    """

    def add(self, aor, registrar, *, user, password="", interval=None, realm=None,
            contact=None, transport=None, auth=None, k=None, op=None, opc=None,
            amf=None, sqn=None, ipsec=False, ue_port_c=None, ue_port_s=None,
            ipsec_alg=None, ipsec_ealg=None, ipsec_offer=None, imei=None,
            ims_features=None,
            local_addr=None, require_local_addr=False, refresh_window=None):
        raise NotImplementedError("registration.add() not available — no registrant in config")

    def set_local_addr(self, aor, local_addr):
        raise NotImplementedError("registration.set_local_addr() not available — no registrant in config")

    def find_by_local(self, local):
        raise NotImplementedError("registration.find_by_local() not available — no registrant in config")

    def counts(self):
        raise NotImplementedError("registration.counts() not available — no registrant in config")

    def remove(self, aor):
        raise NotImplementedError("registration.remove() not available — no registrant in config")

    def refresh(self, aor):
        raise NotImplementedError("registration.refresh() not available — no registrant in config")

    def list(self):
        raise NotImplementedError("registration.list() not available — no registrant in config")

    def status(self, aor):
        raise NotImplementedError("registration.status() not available — no registrant in config")

    def count(self):
        raise NotImplementedError("registration.count() not available — no registrant in config")

    def service_route(self, aor):
        raise NotImplementedError("registration.service_route() not available — no registrant in config")

    def associated_uris(self, aor):
        raise NotImplementedError("registration.associated_uris() not available — no registrant in config")

    def flow(self, aor, ue_ip=None):
        raise NotImplementedError("registration.flow() not available — no registrant in config")

    @staticmethod
    def on_change(fn):
        """Register a handler for outbound registration state changes.

        The handler receives (aor, event_type, state) where:
          - aor: str — Address of Record (e.g. "sip:trunk@carrier.com")
          - event_type: str — "registered", "refreshed", "failed", "deregistered",
            or "awaiting_address" (the entry needs an address of its own and has none)
          - state: dict — {"expires_in": int, "failure_count": int, "registrar": str,
            "status_code": int (only present when event_type is "failed")}

        Usage:
            @registration.on_change
            def on_trunk_change(aor, event_type, state):
                ...
        """
        is_async = _asyncio.iscoroutinefunction(fn)
        _registry.register("registration.on_change", None, fn, is_async)
        return fn


class _SubscribeStateStub:
    """Pre-startup stub for ``proxy.subscribe_state``.

    The real, Rust-backed namespace is installed onto ``proxy`` by
    ``install_siphon_module()`` before any user handler runs.  If a
    handler ever lands on this stub it means the singleton wasn't
    registered before the script was loaded — every method below raises
    a self-describing :class:`NotImplementedError` so the failure points
    at the cause instead of an opaque ``AttributeError``.
    """

    _ERROR = (
        "proxy.subscribe_state.{name}() not available — the Rust "
        "namespace was not installed before the script was loaded. "
        "This is a siphon startup-ordering bug; the subscribe_state "
        "singleton must be registered before ScriptEngine::new()."
    )

    def create(self, request, expires=None):
        raise NotImplementedError(self._ERROR.format(name="create"))

    def accept(self, request, expires=None):
        raise NotImplementedError(self._ERROR.format(name="accept"))

    def get(self, id):
        raise NotImplementedError(self._ERROR.format(name="get"))

    def find(self, call_id, local_tag, remote_tag):
        raise NotImplementedError(self._ERROR.format(name="find"))

    def for_resource(self, uri, event):
        raise NotImplementedError(self._ERROR.format(name="for_resource"))

    def send(
        self,
        ruri,
        event,
        expires,
        accept=None,
        target_uri=None,
        headers=None,
        timeout_ms=2000,
    ):
        raise NotImplementedError(self._ERROR.format(name="send"))

    @property
    def local_count(self):
        raise NotImplementedError(self._ERROR.format(name="local_count"))


class _LcrNamespace:
    """Stub for the ``lcr`` namespace — B2BUA-only Least-Cost Routing.

    The real, Rust-backed namespace is installed by ``install_siphon_module()``
    when the top-level ``lcr:`` block is configured. Reaching this stub means
    either ``lcr:`` is not configured or the singleton wasn't registered before
    the script loaded; the method below raises a self-describing error.
    """

    _ERROR = (
        "lcr.{name}() not available — configure the top-level `lcr:` block in "
        "siphon.yaml (api_url, …). LCR is B2BUA-only; call it from "
        "@b2bua.on_invite."
    )

    async def route(self, call, trunk_group=None, attributes=None):
        raise NotImplementedError(self._ERROR.format(name="route"))


# ---------------------------------------------------------------------------
# Module-level singletons
# ---------------------------------------------------------------------------

proxy = _ProxyNamespace()
registrar = _RegistrarNamespace()
b2bua = _B2buaNamespace()
auth = _AuthNamespace()
log = _LogNamespace()
cache = _CacheNamespace()
rtpengine = _RtpEngineNamespace()
gateway = _GatewayNamespace()
registration = _RegistrationNamespace()
li = _LiNamespace()
lcr = _LcrNamespace()


# ---------------------------------------------------------------------------
# Presence namespace (stub — replaced by Rust when presence store is active)
# ---------------------------------------------------------------------------

class _PresenceNamespace:
    """Namespace for SIP presence operations (stub)."""

    def publish(self, entity, pidf_xml, expires=3600):
        raise NotImplementedError("presence.publish() not available — presence store not initialized")

    def lookup(self, entity):
        raise NotImplementedError("presence.lookup() not available — presence store not initialized")

    def subscribe(self, subscriber, resource, event="presence", expires=3600):
        raise NotImplementedError("presence.subscribe() not available — presence store not initialized")

    def subscribe_dialog(self, subscriber, resource, event, expires, call_id, from_tag, to_tag, route_set=None):
        raise NotImplementedError("presence.subscribe_dialog() not available — presence store not initialized")

    def unsubscribe(self, subscription_id):
        raise NotImplementedError("presence.unsubscribe() not available — presence store not initialized")

    def subscribers(self, resource):
        raise NotImplementedError("presence.subscribers() not available — presence store not initialized")

    def next_version(self, subscription_id):
        raise NotImplementedError("presence.next_version() not available — presence store not initialized")

    def notify(self, subscription_id, body=None, content_type=None, subscription_state="active",
               wait_for_response=False, timeout_ms=2000):
        raise NotImplementedError("presence.notify() not available — presence store not initialized")


presence = _PresenceNamespace()


# ---------------------------------------------------------------------------
# Diameter namespace (stub — replaced by Rust when diameter: is configured)
# ---------------------------------------------------------------------------

class _DiameterNamespace:
    """Stub diameter namespace with decorator support.

    When ``diameter:`` is configured, the Rust DiameterNamespace replaces this.
    The decorator still needs to be available for registration even before the
    Rust instance is injected (decorators run at import time).
    """

    @staticmethod
    def on_request(fn):
        """Register a handler for any inbound Diameter request.

        There are no per-command decorators: read ``req.command_name`` and
        answer with ``req.answer(code)`` / ``req.reject(code)`` /
        ``await req.forward_to(peer)``.
        """
        is_async = _asyncio.iscoroutinefunction(fn)
        _registry.register("diameter.on_request", None, fn, is_async)
        return fn


diameter = _DiameterNamespace()


# ---------------------------------------------------------------------------
# SBI namespace (5G Service Based Interfaces — N5/Npcf policy authorization)
# ---------------------------------------------------------------------------

class BsfError(RuntimeError):
    """Raised by ``sbi.discover_pcf_binding()`` when the BSF is unhealthy
    (5xx / timeout / transport / malformed body).

    No binding for the UE IP is **not** a ``BsfError``: the BSF answers 204
    (TS 29.521), or 404 on some servers, and the lookup returns ``None`` (the
    4G UE case).  This Python class is only a pre-injection
    fallback so ``except sbi.BsfError`` resolves before the Rust singleton is
    wired; once ``sbi._inner`` is injected, ``sbi.BsfError`` forwards to the
    Rust exception type (which is what ``discover_pcf_binding`` actually
    raises).
    """


class _SbiNamespace:
    """SBI namespace façade.

    Data methods (``create_session``, ``discover_pcf_binding``, …) forward to
    the Rust-backed singleton, injected at startup as ``self._inner`` — the
    same pattern ``_ProxyNamespace`` uses for ``_utils``.  Forwarding (rather
    than replacing the module attribute) means a script that did
    ``from siphon import sbi`` before the singleton was wired still reaches the
    Rust impl, and the Python ``@on_event`` decorator (which the Rust namespace
    does not implement) keeps working.

    ``__getattr__`` delegates any other attribute (notably ``BsfError``) to the
    injected singleton so ``except sbi.BsfError`` catches the actual Rust
    exception type once wired.
    """

    def __init__(self):
        # Replaced at startup by the Rust SbiNamespace (set_sbi_singleton /
        # install_siphon_module).  None until then.
        self._inner = None

    def __getattr__(self, name):
        inner = object.__getattribute__(self, "__dict__").get("_inner")
        if inner is not None:
            return getattr(inner, name)
        if name == "BsfError":
            # Pre-injection fallback so `except sbi.BsfError` resolves.
            return BsfError
        raise AttributeError(
            f"sbi.{name} not available — sbi: not configured "
            "(needs npcf_url and/or bsf_url)"
        )

    def create_session(self, *args, **kwargs):
        """Create an N5 app session for QoS policy authorization.

        Requires ``sbi:`` configuration with ``npcf_url``.

        Args:
            af_app_id: AF-Application identifier (default "IMS Services").
            sip_call_id: SIP Call-ID of the call, for correlation in siphon's
                own log.  Not sent to the PCF (TS 29.514 has no such attribute).
            supi: Subscription Permanent Identifier.
            ue_ipv4: UE IPv4 address.
            ue_ipv6: UE IPv6 address.
            dnn: Data Network Name.
            notif_uri: base URI of the PCF callback listener,
                ``http://<sbi.notif_listen>/sbi/events``.  The PCF posts a
                termination to ``{notif_uri}/terminate`` and, with ``events``,
                events to ``{notif_uri}/notify``.
            media_components: list of media-component dicts.  See the
                project docs for the full shape (mirrors
                ``diameter.rx_aar``).
            pcf_uri: per-call N5 target — the discovered PCF.  In ``indirect``
                communication mode it becomes the ``3gpp-Sbi-Target-apiRoot``
                routed via the SCP; in ``direct`` mode it is the POST base.
            events: PCF events to subscribe to (``AfEvent`` names such as
                ``"FAILED_RESOURCES_ALLOCATION"``), each with ``notifMethod``
                ``EVENT_DETECTION``.  Requires ``notif_uri``.
            mcptt_id: ``mcpttId``, marking an MCPTT session (``"mcpttp"`` or
                ``"mcpttq"``, the Resource-Priority namespace).
            mc_video_id: ``mcVideoId``, the same for an MCVideo session.
            res_prio: ``resPrio``: an int from 0 (lowest) to 15 (highest),
                sent as ``PRIO_<n+1>``, or ``"PRIO_1"`` to ``"PRIO_16"``.

        Returns:
            Dict with ``app_session_id``, ``authorized`` and
            ``app_session_uri``, or None.

        Raises:
            ValueError: neither ``notif_uri`` nor ``sbi.notif_uri`` is set
                (``notifUri`` is required on a create), ``events`` is empty,
                or ``res_prio`` is out of range.
        """
        inner = self.__dict__.get("_inner")
        if inner is None:
            raise NotImplementedError(
                "sbi.create_session() requires sbi: with npcf_url in config"
            )
        return inner.create_session(*args, **kwargs)

    def delete_session(self, *args, **kwargs):
        """Delete an N5 app session.

        Args:
            session_id: The app session id from create_session(), or the
                absolute ``app_session_uri`` for replica-independent teardown.

        Returns:
            True when the session is gone: deleted (2xx) or already removed by
            the PCF (404, e.g. after a termination).  False when the delete
            failed; the session stays tracked.
        """
        inner = self.__dict__.get("_inner")
        if inner is None:
            raise NotImplementedError(
                "sbi.delete_session() requires sbi: with npcf_url in config"
            )
        return inner.delete_session(*args, **kwargs)

    def update_session(self, *args, **kwargs):
        """Update an N5 app session (media renegotiation, event subscription).

        Args:
            session_id: The app session id to update, or the absolute
                ``app_session_uri``.
            media_components: list of media-component dicts (same shape as
                ``create_session``).
            events: replace the subscribed PCF events.  ``None`` sends no
                subscription and leaves the PCF's untouched.
            notif_uri: new callback base for the subscription; only sent
                with ``events``.
            mcptt_id, mc_video_id, res_prio: as in ``create_session``, for the
                priority adjustment of a mission critical session.  ``None``
                leaves the member out of the merge patch.

        Returns:
            Dict with ``app_session_id`` and ``authorized``, or None.

        Raises:
            ValueError: ``events`` is empty, ``notif_uri`` without ``events``,
                or ``res_prio`` is out of range.
        """
        inner = self.__dict__.get("_inner")
        if inner is None:
            raise NotImplementedError(
                "sbi.update_session() requires sbi: with npcf_url in config"
            )
        return inner.update_session(*args, **kwargs)

    def discover_pcf_binding(self, *args, **kwargs):
        """Nbsf_Management discovery — look up the PCF binding for a UE IP.

        Returns a binding dict (BSF 200, 5G; incl. a ready-to-use ``pcf_uri``),
        ``None`` (BSF 204 or 404, 4G), or raises ``sbi.BsfError`` (BSF unhealthy).
        Requires ``sbi:`` configuration with ``bsf_url``.

        Args:
            ue_ipv4: UE IPv4 address (the IPsec SA peer).
            ue_ipv6: UE IPv6 address, sent as ``ipv6Prefix`` with ``/128``
                appended (TS 29.521) unless it already carries a prefix
                length.  Exactly one of ue_ipv4 / ue_ipv6.
        """
        inner = self.__dict__.get("_inner")
        if inner is None:
            raise NotImplementedError(
                "sbi.discover_pcf_binding() requires sbi: with bsf_url in config"
            )
        return inner.discover_pcf_binding(*args, **kwargs)

    @staticmethod
    def on_event(fn):
        """Register handler for incoming PCF event notifications (N5).

        Handler receives the PCF's ``EventsNotification`` verbatim as a dict
        (3GPP wire names), posted to ``{notif_uri}/notify``.

        Usage:
            @sbi.on_event
            def handle_pcf_event(event):
                for notif in event.get("evNotifs", []):
                    if notif["event"] == "FAILED_RESOURCES_ALLOCATION":
                        log.warn("PCF could not allocate the media resources")
        """
        is_async = _asyncio.iscoroutinefunction(fn)
        _registry.register("sbi.on_event", None, fn, is_async)
        return fn

    @staticmethod
    def on_terminate(fn):
        """Register handler for PCF app-session termination (N5).

        Handler receives the PCF's ``TerminationInfo`` verbatim as a dict
        (``termCause``, ``resUri``), posted to ``{notif_uri}/terminate``.
        ``resUri`` is the ``app_session_uri`` ``create_session`` returned.

        Usage:
            @sbi.on_terminate
            def handle_termination(termination):
                sbi.delete_session(termination["resUri"])
        """
        is_async = _asyncio.iscoroutinefunction(fn)
        _registry.register("sbi.on_terminate", None, fn, is_async)
        return fn


sbi = _SbiNamespace()


# ---------------------------------------------------------------------------
# SRS namespace (Session Recording Server — accepts SIPREC INVITEs)
# ---------------------------------------------------------------------------

class _SrsNamespace:
    """Namespace for SRS (Session Recording Server) event handlers."""

    @staticmethod
    def on_invite(fn):
        """Register handler for incoming SIPREC INVITE (recording request).

        The handler receives (request, metadata) where:
          - request: Request object (the SIPREC INVITE)
          - metadata: RecordingMetadata (parsed XML — participants, streams, session_id)

        Return True to accept the recording, False to reject (403).

        Usage:
            @srs.on_invite
            async def on_recording(request, metadata):
                log.info(f"Recording: {metadata.session_id}")
                return True
        """
        is_async = _asyncio.iscoroutinefunction(fn)
        _registry.register("srs.on_invite", None, fn, is_async)
        return fn

    @staticmethod
    def on_session_end(fn):
        """Register handler called when a recording session ends.

        The handler receives (session,) where:
          - session: SrsSession (session_id, participants, duration, recording_dir)

        Usage:
            @srs.on_session_end
            async def on_recording_end(session):
                log.info(f"Recording {session.session_id} done, {session.duration}s")
        """
        is_async = _asyncio.iscoroutinefunction(fn)
        _registry.register("srs.on_session_end", None, fn, is_async)
        return fn


srs = _SrsNamespace()


# ---------------------------------------------------------------------------
# Timer namespace — periodic callbacks (like OpenSIPS timer_route)
# ---------------------------------------------------------------------------

class _TimerNamespace:
    """Namespace for periodic timer callbacks.

    Timer handlers run on a Tokio interval in the Rust runtime.
    They receive no SIP request/call context but can use all other
    namespaces (registrar, cache, gateway, log, etc.).
    """

    def every(self, seconds, name=None, jitter=0):
        """Register a periodic timer callback.

        Usage:
            @timer.every(seconds=30)
            async def health_check():
                ...

            @timer.every(seconds=300, name="stats", jitter=10)
            def push_stats():
                ...

        Args:
            seconds: Interval between invocations.
            name: Optional name for logging (defaults to function name).
            jitter: Random jitter in seconds added to each interval (default 0).
        """
        def decorator(fn):
            timer_name = name if name is not None else fn.__name__
            is_async = _asyncio.iscoroutinefunction(fn)
            metadata = {"seconds": seconds, "name": timer_name, "jitter": jitter}
            _registry.register("timer.every", None, fn, is_async, metadata)
            return fn
        return decorator


timer = _TimerNamespace()


# ---------------------------------------------------------------------------
# Metrics namespace (stub — replaced by Rust at startup)
# ---------------------------------------------------------------------------

class _MetricsNamespace:
    """Custom Prometheus metrics from Python scripts (stub).

    Usage:
        from siphon import metrics

        counter = metrics.counter("my_total", "My counter")
        counter.inc()
    """

    def counter(self, name, help, labels=None):
        raise NotImplementedError("metrics.counter() not available — metrics not initialized")

    def gauge(self, name, help, labels=None):
        raise NotImplementedError("metrics.gauge() not available — metrics not initialized")

    def histogram(self, name, help, labels=None, buckets=None):
        raise NotImplementedError("metrics.histogram() not available — metrics not initialized")


metrics = _MetricsNamespace()


# ---------------------------------------------------------------------------
# ISC namespace (stub — replaced by Rust at startup)
# ---------------------------------------------------------------------------

class _IscNamespace:
    """Initial Filter Criteria evaluation for ISC routing (stub).

    Used by the S-CSCF to determine which Application Servers a SIP
    request must be routed through, based on the subscriber's service
    profile received from the HSS via Diameter Cx SAR.

    Usage:
        from siphon import isc

        # Store per-user iFC profile (from Cx SAR user_data XML)
        count = isc.store_profile("sip:alice@ims.example.com", ifc_xml)

        # Evaluate iFCs for a request
        matches = isc.evaluate("sip:alice@ims.example.com", "INVITE",
                               "sip:bob@example.com", headers, "originating")
    """

    def store_profile(self, aor, ifc_xml):
        raise NotImplementedError("isc.store_profile() not available — ISC not initialized")

    def remove_profile(self, aor):
        raise NotImplementedError("isc.remove_profile() not available — ISC not initialized")

    def has_profile(self, aor):
        raise NotImplementedError("isc.has_profile() not available — ISC not initialized")

    def evaluate(self, aor, method, ruri, headers, session_case="originating"):
        raise NotImplementedError("isc.evaluate() not available — ISC not initialized")

    def profile_count(self):
        raise NotImplementedError("isc.profile_count() not available — ISC not initialized")


isc = _IscNamespace()


# ---------------------------------------------------------------------------
# SDP namespace (stub — replaced by Rust at startup)
# ---------------------------------------------------------------------------

class _SdpNamespace:
    """SDP parser and manipulator (stub).

    Usage:
        from siphon import sdp

        s = sdp.parse(request)
        s.get_attr("group")
        s.media[0].set_attr("des", "qos optional local sendrecv")
        s.apply(request)
    """

    def parse(self, source):
        raise NotImplementedError("sdp.parse() not available — SDP namespace not initialized")


sdp = _SdpNamespace()


# ---------------------------------------------------------------------------
# QoS namespace (stub — replaced by Rust at startup)
# ---------------------------------------------------------------------------

class _QosNamespace:
    """SDP → IPFilterRule helper (stub).

    Usage:
        from siphon import qos

        components = qos.media_flows_from_sdp(
            offer=request.body, answer=reply.body, direction="orig",
        )
        diameter.rx_aar(framed_ip=request.source_ip, media_components=components)

    Each sub-component carries the uplink flow as ``permit in`` from the UE
    and the downlink flow as ``permit out`` to the UE (TS 29.214 clause 5.3.8).
    """

    def media_flows_from_sdp(self, *, offer, answer, direction="orig"):
        raise NotImplementedError(
            "qos.media_flows_from_sdp() not available — QoS namespace not initialized"
        )


qos = _QosNamespace()


# ---------------------------------------------------------------------------
# numbers namespace (stub — replaced by Rust at startup)
# ---------------------------------------------------------------------------

class _NumbersNamespace:
    """E.164 number parsing / formatting (stub).

    Usage:
        from siphon import numbers

        n = numbers.parse("0031612345678")
        n.e164        # "+31612345678"
        n.national    # "0612345678"
        n.format("plain")
    """

    def parse(self, raw, home=None):
        raise NotImplementedError(
            "numbers.parse() not available — numbers namespace not initialized"
        )

    def policy_names(self):
        return []


numbers = _NumbersNamespace()


# ---------------------------------------------------------------------------
# config namespace (stub, replaced by Rust at startup)
# ---------------------------------------------------------------------------

class _ConfigNamespace:
    """Operator-supplied configuration for the script (stub: an empty document).

    Usage:
        from siphon import config

        gateway = config.get("routes.default.gateway", "carrier-a")
        prefixes = config.require("routes.prefixes")
    """

    def get(self, key, default=None):
        return {} if key == "" else default

    def require(self, key):
        if key == "":
            return {}
        raise LookupError(
            'script_config key "%s" is not set (no "%s" at the top level)'
            % (key, key.split(".")[0])
        )


config = _ConfigNamespace()
