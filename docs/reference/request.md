# Request

The `Request` object is passed to every `@proxy.on_request` handler. It gives
read access to the parsed SIP message and methods to reply, relay, fork, and
rewrite headers before forwarding.

```python
from siphon import proxy

@proxy.on_request("INVITE")
def route(request):
    if request.ruri.is_local:
        request.relay()
    else:
        request.reply(403, "Forbidden")
```

A proxied call can be captured to the per-call pcap spool with
`request.capture()`; see [Capturing a call to a pcap spool](call.md#capturing-a-call-to-a-pcap-spool-capturepcap).

::: siphon_sdk.request.Request
