# Gateway

The `gateway` namespace manages named groups of SIP destinations with health
probing and pluggable load-balancing (round-robin, weighted, consistent hash).

```python
from siphon import gateway

gw = gateway.select("carriers", key=request.call_id)
if gw:
    request.relay(gw.uri)
```

## `gateway` namespace

::: siphon_sdk.mock_module.MockGateway

## `Destination`

A single destination returned by `gateway.select()` / `gateway.list()`.

::: siphon_sdk.mock_module.MockDestination

## Health states

`Destination.state` is one of:

| State | Meaning | Selected | `healthy` |
|---|---|---|---|
| `"unprobed"` | Its group is not health-checked (`probe.enabled: false`, or `gateway.add_group(..., probe=False)`). | yes | `True` |
| `"unknown"` | Its group is probed, but no probe has answered it yet. | only when nothing in the group is up | `False` |
| `"up"` | The last probe answered with anything but `503`, or `gateway.mark_up()`. | yes | `True` |
| `"down"` | Probes failed, a `503` / `Retry-After`, or `gateway.mark_down()`. | never | `False` |

A destination starts `"unknown"` when its group's prober takes it on: at
start-up, when a source adds it, or when a definition change rebuilds it. A
group's prober probes as it starts, so a destination that answers is `"up"`
within one probe round trip. The first failed probe of a destination that has
never answered takes it `"down"`; one that has answered is taken down only after
`failure_threshold` failed probes in a row, so one lost probe does not take a
working trunk out. A destination carried over by a reconcile keeps its state.

Unknown is a last resort: `gateway.select()` returns one only when no healthy
destination matches, across every priority tier, so a new trunk that does not
answer never takes traffic from one that does, while a node that has just
started still routes before its first probe answers. `bool(dest)` is `False`
only for `"down"`, so `if gw:` after `select()` holds for a last-resort pick.

```python
for dest in gateway.list("carriers"):
    probe = dest.last_probe
    status = "no probe yet" if probe is None else (probe.status or "no answer")
    log.info(f"{dest.uri}: {dest.state} ({status})")
```

::: siphon_sdk.mock_module.ProbeResult

## Rejected destinations

`gateway.rejected()` lists what is in no group because it could not be built:
an unresolvable host, a transport siphon cannot dial, a secret without a
username, a source group whose name `siphon.yaml` already holds. `gateway.groups`
entries are recorded once at start-up; the gateway source's rows are replaced on
every poll.

```python
for group, uri, reason in gateway.rejected():
    log.warn(f"{group}: {uri} is not in service: {reason}")
```

::: siphon_sdk.mock_module.RejectedDestination
