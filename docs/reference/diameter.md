# Diameter

The `diameter` namespace exposes the IMS Diameter interfaces — Cx (HSS),
Rx (PCRF), Sh (HSS AS), and Rf (offline charging) — plus a unified inbound
`@diameter.on_request` hook for serving requests (RAR, PNR, ASR, …).

```python
from siphon import diameter

@diameter.on_request
async def handle(request):
    if request.command_name == "RAR":
        return request.answer(2001)
    return request.reject(3002)
```

### What siphon answers when the handler does not

A request the script does not answer itself gets one of three codes, and they
are meant to be distinguishable at the peer:

| Result-Code | When |
|---|---|
| `3002` DIAMETER_UNABLE_TO_DELIVER | Nothing serves the request: no `@diameter.on_request` matched its application and command, or the handler that matched returned `None`. |
| `5012` DIAMETER_UNABLE_TO_COMPLY | siphon has a handler and could not carry it out: it raised, returned something that is not a `DiameterAnswer`, or produced an answer that would not serialize. Logged at `error` with the handler's name and the exception. |
| `5014` DIAMETER_INVALID_AVP_LENGTH | The inbound message did not parse. |

These three are the generic `answer-message` of RFC 6733 section 7.2, with the
header E bit set and an `Error-Message` saying which case it was, because
siphon cannot compose the answer of a command it has no handler's answer for.
An answer the handler builds is different: `request.answer(code)` and
`request.reject(code)` set the E bit for a protocol error (3xxx) only. A
permanent failure (5xxx) a handler answers, such as `request.answer(5012)` to
a Registration-Termination-Request for a user it does not serve, is an answer
of the command and goes out with the bit clear (section 7.1.5).

The 3002/5012 split matters most on Ro, where a `3002` to a CCR-UPDATE is read
as a credit denial and the call is torn down. A handler that raises is a fault
on siphon's side of the interface, not a decision about the subscriber's
credit, so it answers `5012` — which lets an operator tell a script fault from
an OCS denial instead of seeing every live call die at its first
re-authorisation with nothing pointing at the script.

Returning `None` stays `3002` on purpose: declining is a routing answer, and it
is the documented way for a handler to say "not mine".

### Application names

A filter on `@diameter.on_request` can name the application as well as the
command (`"S6a:ULR"`, `"Gx:CCR"`), and `diameter.send_request(...,
application=...)` and `diameter.routes[].application` take the same names.
They are case-insensitive in a script and lowercase in `siphon.yaml`.

| Name | Application-Id | Vendor-Id | Specification |
|---|---|---|---|
| `Cx` | 16777216 | 10415 | TS 29.229 |
| `Sh` | 16777217 | 10415 | TS 29.329 |
| `Rx` | 16777236 | 10415 | TS 29.214 |
| `Gx` | 16777238 | 10415 | TS 29.212 |
| `Sy` | 16777302 | 10415 | TS 29.219 |
| `S6a` | 16777251 | 10415 | TS 29.272 |
| `S13` | 16777252 | 10415 | TS 29.272 |
| `S6c` | 16777312 | 10415 | TS 29.338 |
| `SGd` | 16777313 | 10415 | TS 29.338 |
| `Zh` | 16777221 | 10415 | TS 29.109 |
| `Zn` | 16777220 | 10415 | TS 29.109 |
| `SWm` | 16777264 | 10415 | TS 29.273 clause 7 |
| `SWx` | 16777265 | 10415 | TS 29.273 clause 8 |
| `S6b` | 16777272 | 10415 | TS 29.273 clause 9 |
| `Ro` | 4 | none | RFC 8506, TS 32.299 |
| `Rf` | 3 | none | RFC 6733, TS 32.299 |

Some command codes belong to more than one application: Credit-Control (272)
is both Ro and Gx, Re-Auth (258) both Rx and Gx, Multimedia-Auth (303) both Cx
and Zh. Subscribe-Notifications on Sh (308) and Spending-Status-Notification on
Sy (8388636) are both abbreviated SNR (and SNA), so a bare `"SNR"` stays Sh's
and `"Sy:SNR"` is Sy's; the same goes for `send_request`, `originate` and the
`commands` of a `retry` entry, which read the abbreviation in the application
they are given. A bare `"CCR"` filter matches
the command on any application; `"Gx:CCR"` and `"Ro:CCR"` match only their own
Application-Id, so one script can serve both without either handler seeing the
other's requests.

```python
@diameter.on_request("Gx:CCR")
def gx_credit_control(request):
    return request.answer(2001)

@diameter.on_request("Ro:CCR")
def ro_credit_control(request):
    return request.answer(2001)
```

An application listed under `diameter.routes` is advertised to that peer in
the CER: the 3GPP ones as a `Vendor-Specific-Application-Id` holding
`Vendor-Id` 10415 and the `Auth-Application-Id`, Ro as a bare
`Auth-Application-Id`, Rf as a bare `Acct-Application-Id`.

## Capabilities exchange: the applications siphon advertises

A node that accepts Diameter connections (`diameter.listen` with `clients`)
lists the applications it serves in the Capabilities-Exchange-Answer, as
RFC 6733 §5.3 requires. The list has two sources:

1. Every application named in a registered `@diameter.on_request` filter:
   `@diameter.on_request("S6a:AIR")` makes the node an S6a server.
2. The `applications` list in the configuration, for what the filters do not
   say.

A bare-command filter (`"RAR"`) or a catch-all handler names no application,
so it adds nothing to the list. siphon does not fall back to every application
its dictionary knows, because that would claim interfaces the script may not
implement. A script that serves through such handlers lists its applications
in the configuration, and a relay lists `relay`:

```yaml
diameter:
  listen:
    tcp: "0.0.0.0:3868"
  origin_host: "hss.epc.mnc001.mcc001.3gppnetwork.org"
  origin_realm: "epc.mnc001.mcc001.3gppnetwork.org"
  applications: [s6a, cx]      # cx, sh, rx, gx, sy, ro, rf, s6a, s13, s6c, sgd, zh, zn, or relay
  clients:
    - name: mme
      allowed_ips: ["192.0.2.0/24"]
```

With `tenants:`, each tenant has its own `applications` next to its
`identity`. The handlers belong to the one script, so the applications their
filters name are advertised to every tenant.

On the wire a 3GPP application goes out as a `Vendor-Specific-Application-Id`
(Vendor-Id 10415 with the Auth-Application-Id) and as an `Auth-Application-Id`,
base accounting (Rf) as an `Acct-Application-Id`, and `relay` as
`Auth-Application-Id` 0xffffffff. The list is read from the running script at
each handshake, so a reload that adds or removes a handler changes what the
next connection is told.

The same list goes into the Capabilities-Exchange-Request siphon sends on the
connections it opens for that tenant, `servers` and `connect_to`.

### When a connecting peer is refused

siphon compares the application ids in the peer's CER with its own list. It
looks at every `Auth-Application-Id` and `Acct-Application-Id`, including the
ones inside a `Vendor-Specific-Application-Id`, and ignores the Vendor-Id.

| siphon's list | The peer's CER | Outcome |
|---|---|---|
| empty | anything | Accepted. The CEA lists no application. |
| contains `relay` | anything | Accepted. |
| not empty | contains the Relay application (0xffffffff) | Accepted. |
| not empty | shares at least one application | Accepted. |
| not empty | shares none, or lists none at all | CEA with `5010` DIAMETER_NO_COMMON_APPLICATION, then the connection is closed. The CEA still lists what siphon serves. |

The refusal is logged at `warn` with the peer's name, what it offered and what
this node serves.

The first row is what siphon did for every peer before it advertised
applications at all, and it is kept so that a relay or agent written as a
catch-all handler keeps accepting its peers without a configuration change.
Such a node answers with a CEA that names no application, which a strict peer
refuses on its side, and siphon says so with a `warn` at startup. Setting
`applications` (to `[relay]` for an agent) fixes it.

Two things follow for a script that mixes filter styles. A script with
`@diameter.on_request("S6a:AIR")` and a catch-all for everything else
advertises S6a alone, and refuses a peer that offers only Cx. List the other
applications, or `relay`, under `applications`. And a peer that sends a CER
with no application in it is refused by any node whose list is not empty.

## Cx: registration

The I-CSCF asks the HSS which S-CSCF serves a user with `diameter.cx_uar`,
and the S-CSCF fetches authentication vectors with a Multimedia-Auth-Request.
Both commands require the private user identity as User-Name, and the MAR
also the S-CSCF's own SIP URI as Server-Name (TS 29.229 clauses 6.1.1 and
6.1.7).

```python
from siphon import auth, diameter

SCSCF_URI = "sip:scscf.ims.example.com:6060"

# I-CSCF. user_name is the username of the REGISTER's Authorization header;
# leave it out and it is derived from the public identity (TS 24.229 5.3.1.2).
result = await diameter.cx_uar(public_identity, visited_network, user_name=private_identity)

# S-CSCF, IMS AKA or SIP Digest: the MAR, the 401 challenge and the
# verification in one call.
if not await auth.require_ims_digest(request, realm=REALM, server_name=SCSCF_URI):
    return

# Or the MAR on its own, for another scheme or to hold the vector yourself.
answer = await diameter.cx_mar(public_identity, private_identity, SCSCF_URI,
                               scheme="SIP Digest")
ha1 = answer["auth_items"][0]["digest_ha1"]
```

`auth.require_ims_digest` asks for the scheme the REGISTER calls for
(`Digest-AKAv1-MD5`, `SIP Digest` or `Unknown`, see
[IMS AKA or SIP Digest](security.md#ims-aka-or-sip-digest)), takes
Public-Identity from the To header of the REGISTER and User-Name from its
Authorization header (or derives it), and sends the MAR to the peer the `cx`
route names. Pass `server_name`: without it
the MAR goes out with no Server-Name, a warning is logged, and an HSS that
checks the command answers `DIAMETER_MISSING_AVP`. Checked against Wireshark's
Diameter dissector with `scripts/validate_diameter_cx_requests.sh`.

What the HSS answers decides what `require_ims_digest` does:

| The HSS answers | `require_ims_digest` |
|---|---|
| `DIAMETER_SUCCESS` with an item in the scheme asked for | sets the 401 challenge, returns `False` |
| `DIAMETER_SUCCESS` with an item that names another scheme than the one named | raises `RuntimeError` and logs an error, no challenge |
| `DIAMETER_SUCCESS` to `Unknown` in a scheme that is not implemented | sets `403 Forbidden`, returns `False`, logs an error |
| `DIAMETER_SUCCESS` without `SIP-Auth-Data-Item`, or for IMS AKA without `SIP-Authenticate` or `SIP-Authorization`, or for SIP Digest without a usable `SIP-Digest-Authenticate` | raises `RuntimeError` and logs an error, no challenge |
| `DIAMETER_ERROR_AUTH_SCHEME_NOT_SUPPORTED` (5006) | sets `403 Forbidden`, returns `False`, logs a warning |
| any other result | sets `403 Forbidden`, returns `False`, logs a warning with the result |
| nothing (transport error or timeout) | raises `RuntimeError` |

Neither H(A1) nor the response of the UE is written to the log at any level.

After a successful authentication the S-CSCF tells the HSS with
`diameter.cx_sar`, which takes the private identity as `user_name=`
(`request.auth_user`): TS 29.228 Table 6.1.2.1 requires it in the request
whenever the S-CSCF has it.

```python
await diameter.cx_sar(public_identity, SCSCF_URI, 1, user_name=request.auth_user)
```

### IMS restoration

TS 23.380 clause 4 has the S-CSCF back a registration up in the HSS and
rebuild it from there after a restart or on a reselected S-CSCF. The Cx
members (TS 29.229 clause 6.3.46 to 6.3.52, 6.3.62, 6.3.63, 6.3.70, 6.3.71,
6.3.74 to 6.3.76) are keywords of `diameter.cx_sar`:

| Keyword | Sent as |
|---|---|
| `ims_restoration=True` | feature bit 2 (IMS-Restoration-Indication) in Supported-Features |
| `restoration_info={...}` | SCSCF-Restoration-Info: `user_name`, `restoration_info` (list of `path`, `contact`, optional `initial_cseq_sequence_number`, `call_id`, `subscription_info`, `pcscf_subscription_info`), optional `registration_time_out` (Unix seconds), `sip_authentication_scheme` |
| `user_data_already_available=True` | User-Data-Already-Available 1, for an update of the restoration information alone (§4.6.2) |
| `multiple_registration=True` | Multiple-Registration-Indication |
| `pcscf_restoration_mechanism=True` | feature bit 3 (P-CSCF-Restoration-mechanism) |
| `pcscf_restoration_indication=True` | SAR-Flags bit 0 |
| `failed_pcscf={"fqdn": ..., "ip_addresses": [...]}` | Failed-PCSCF |

A malformed `restoration_info` or `failed_pcscf` raises `ValueError`, peer or
no peer. The answer adds `experimental_result_code`, `scscf_restoration_info`
(one dict per private identity, in the shape above), `associated_registered_identities`
and `supported_features`. An HSS returning the restoration information of a
registered user answers `DIAMETER_ERROR_IN_ASSIGNMENT_TYPE` (5007) as an
Experimental-Result, so `result_code` is 5007 there.

The restoration AVPs carry the V bit and never the M bit (TS 29.229 table
6.3.1). `diameter.cx_lir(public_identity, user_authorization_type=2)` asks
for the S-CSCF capabilities when the assigned S-CSCF cannot be contacted
(TS 29.228 clause 6.1.4.1 step 2a). `registrar.restore(aor, contact, *,
expires, path=, call_id=, cseq=, auth_user=, aliases=)` binds what came back;
`Contact.sip_instance` and `Contact.reg_id` give a script what it needs to
write a binding back as a Contact.

```python
answer = await diameter.cx_sar(public_identity, SCSCF_URI, 3, ims_restoration=True)
if answer and answer["experimental_result_code"] == 5007:
    for group in answer["scscf_restoration_info"]:
        for entry in group["restoration_info"]:
            registrar.restore(public_identity, entry["contact"], expires=600,
                              path=[entry["path"]], auth_user=group["user_name"])
```

Wireshark's Diameter dictionary (4.6) lacks Registration-Time-Out (661) and
Failed-PCSCF (664 to 666) and marks 654 and 655 M; the validation script
checks those against the table and hand-written octets.

## GBA: Zh and Zn

The Generic Bootstrapping Architecture (TS 33.220) has two Diameter reference
points, both in TS 29.109. On **Zh** a Bootstrapping Server Function asks the
HSS for one authentication vector and the user's GBA security settings (the
GUSS). On **Zn** a Network Application Function asks the BSF for the key
material of a bootstrapping transaction.

```yaml
diameter:
  origin_host: "bsf.mnc001.mcc001.pub.3gppnetwork.org"
  origin_realm: "mnc001.mcc001.pub.3gppnetwork.org"
  peers:
    - name: hss1
      host: "192.0.2.10"
      destination_realm: "ims.mnc001.mcc001.3gppnetwork.org"
  routes:
    - application: zh          # advertised to hss1 in the CER
      peers: [hss1]
```

### Zh: the BSF asks the HSS

Zh uses the Cx command, Multimedia-Auth (303), on its own application
(16777221). The request has no Server-Name and no SIP-Number-Auth-Items, so the
HSS does not run its Cx procedure and stores no S-CSCF name. Do not send a Cx
MAR in its place.

```python
from siphon import diameter

answer = await diameter.zh_mar(impi)
if answer is None:
    ...                                    # no zh peer, or no answer in time
elif answer["experimental_result_code"] == 5401:
    ...                                    # DIAMETER_ERROR_IDENTITY_UNKNOWN
else:
    vector = answer["auth_items"][0]       # the HSS provides one
    rand, autn = vector["authenticate"][:16], vector["authenticate"][16:]
    xres = vector["authorization"]
    ck, ik = vector["confidentiality_key"], vector["integrity_key"]
    guss = answer["guss"]                  # the GBA-UserSecSettings XML, or None

# After a synchronisation failure: RAND as sent, then the AUTS of the terminal.
answer = await diameter.zh_mar(impi, authorization=rand + auts)
```

For IMS AKA the request carries no `SIP-Auth-Data-Item`: TS 29.109 clause 4.2
defines its absence as `Digest-AKAv1-MD5` and advises against sending it.
`authorization=` (30 octets, TS 29.229 clause 6.3.11) adds the item with
`SIP-Authorization`, `scheme=` names another scheme, and `guss_timestamp=`
(Unix seconds) sends the timestamp of the GUSS already held, to which the HSS
answers `guss` `"GUSS TIMESTAMP EQUAL"` when nothing changed.
`GUSS-Timestamp` goes out without the M bit, as Table 6.1 of TS 29.109
requires; every other GBA AVP carries it.

### A Grouped AVP through `send_request`

`diameter.send_request` takes a Grouped AVP as a `dict` of its members, each
keyed and typed like a top-level keyword, in the order of the `dict`. A member
can be a `dict` itself. A Time AVP takes Unix seconds. The Zh request above,
in the generic form:

```python
answer = await diameter.send_request(
    "Multimedia-Auth-Request", "Zh",
    user_name=impi,
    sip_auth_data_item={
        "sip_authentication_scheme": "Digest-AKAv1-MD5",
        "sip_authorization": rand + auts,          # bytes
    })
guss_hex = answer.get("gba_usersecsettings")       # an OctetString reads as hex
```

A member name the dictionary does not know raises `ValueError` naming the
group and the member. A keyword gives an AVP once, so a command that repeats
an AVP at the top level (several `GAA-Service-Identifier`) needs its typed
call. With `peer=None` the generic call takes any connected peer, not the one
the application's route names: pass `peer=` on a node with more than one.

### Zn: the NAF asks the BSF

```python
answer = await diameter.zn_bir(
    b_tid, naf_fqdn.encode() + ua_security_protocol_id,      # NAF-Id, bytes
    gaa_service_identifiers=["1"],
    destination_realm=b_tid.split("@", 1)[1])                # the BSF of the B-TID
if answer and answer["result_code"] == 2001:
    ks_naf = answer["me_key_material"]
    expires = answer["key_expiry_time"]                      # Unix seconds
elif answer and answer["experimental_result_code"] == 5403:
    ...   # DIAMETER_ERROR_TRANSACTION_IDENTIFIER_INVALID: bootstrap again
```

### Zn: the BSF answers

A BSF serves Zn with `@diameter.on_request("Zn:BIR")`, which also makes the
node advertise Zn in its CEA. The handler reads the request with `get_avp`
and builds the answer with `set_avp`. A Time AVP is set from Unix seconds.

TS 29.109 clause 6.2 puts its own result codes (5401, 5402, 5403) "inside an
Experimental-Result AVP and Result-Code AVP shall be absent". Start from
`request.answer(2001)`, which does not set the error bit, remove the
Result-Code and set the group:

```python
TGPP = 10415

@diameter.on_request("Zn:BIR")
def bootstrapping_info(request):
    b_tid = request.get_avp("Transaction-Identifier")        # bytes
    naf_id = request.get_avp("NAF-Id")                       # bytes
    services = [value for code, vendor, value in request.iter_avps()
                if (code, vendor) == (403, TGPP)]            # GAA-Service-Identifier
    gba_u_aware = request.get_avp("GBA_U-Awareness-Indicator") == 1

    answer = request.answer(2001)
    answer.set_avp("Vendor-Specific-Application-Id",
                   [("Vendor-Id", TGPP), ("Auth-Application-Id", 16777220)])
    answer.set_avp("Auth-Session-State", 1)                  # NO_STATE_MAINTAINED

    session = sessions.get(b_tid)
    if session is None:
        answer.remove_avp("Result-Code")
        answer.set_avp("Experimental-Result",
                       [("Vendor-Id", TGPP), ("Experimental-Result-Code", 5403)])
        return answer

    answer.set_avp("ME-Key-Material", session.ks_naf(naf_id))
    answer.set_avp("Key-ExpiryTime", session.expires)        # Unix seconds
    answer.set_avp("BootstrapInfoCreationTime", session.created)
    answer.set_avp("GBA-UserSecSettings", session.uss_list(services))
    return answer
```

siphon carries the messages and knows the AVPs. The key derivation of
TS 33.220, the store of bootstrapping transactions and the authorisation of a
NAF are the script's.

Every message above is checked against Wireshark's Diameter dissector with
`scripts/validate_diameter_gba.sh`: the application id and command code, each
AVP's code, vendor and flags, and that nothing is malformed or unknown.
Wireshark's dictionary names AVP 402 `NAF-Hostname`; TS 29.109 names it
`NAF-Id`, and so does siphon. Not tested against an HSS.

## S13: the EIR answers

On S13 (TS 29.272 clause 5.2.4) an MME, or an SGSN on S13', asks the Equipment
Identity Register whether a terminal may use the network. The request is
ME-Identity-Check (324) on application 16777252, `"ECR"` and `"ECA"` by name.
An EIR serves it with `@diameter.on_request("S13:ECR")`, which also makes the
node advertise S13 in its CEA; a node whose handlers name no application lists
it with `applications: [s13]`.

```yaml
diameter:
  listen:
    tcp: "0.0.0.0:3868"
  origin_host: "eir.epc.mnc001.mcc001.3gppnetwork.org"
  origin_realm: "epc.mnc001.mcc001.3gppnetwork.org"
  applications: [s13]
  clients:
    - name: mme
      allowed_ips: ["192.0.2.0/24"]
```

Terminal-Information is a Grouped AVP: `get_avp` returns its members as
`(code, value, vendor)` tuples, IMEI (1402) and Software-Version (1403) for a
3GPP terminal, or 3GPP2-MEID (1471). The answer carries Equipment-Status
(1445): 0 PERMITTEDLISTED, 1 PROHIBITEDLISTED, 2 TRACKINGLISTED. A terminal the
EIR does not know is answered with DIAMETER_ERROR_EQUIPMENT_UNKNOWN (5422)
inside an Experimental-Result, with no Result-Code and no Equipment-Status
(TS 29.272 clause 7.4.3.5):

```python
TGPP = 10415

@diameter.on_request("S13:ECR")
def me_identity_check(request):
    terminal = {code: value for code, value, vendor
                in request.get_avp("Terminal-Information")}
    imei = terminal.get(1402)                     # 14 digits, no check digit
    status = equipment.get(imei)                  # 0, 1 or 2, or None

    answer = request.answer(2001)
    if status is None:
        answer.remove_avp("Result-Code")
        answer.set_avp("Experimental-Result",
                       [("Vendor-Id", TGPP), ("Experimental-Result-Code", 5422)])
        return answer
    answer.set_avp("Equipment-Status", status)
    return answer
```

siphon carries the messages and knows the AVPs. The equipment list, and what a
tracked terminal means, are the script's.

The CEA of an EIR and the answers above are checked against Wireshark's
Diameter dissector with `scripts/validate_diameter_s13.sh`. Wireshark's
dictionary still names the Equipment-Status values WHITELISTED, BLACKLISTED
and GREYLISTED; TS 29.272 names them as siphon does. Not tested against an MME.

## Rx: QoS and bearer events

`diameter.rx_aar` asks the PCRF to authorize the media of a call. With
`specific_actions` it also subscribes to IP-CAN events (TS 29.214 §5.3.13),
one Specific-Action AVP per value. The PCRF reports each event in an RAR,
which arrives at `@diameter.on_request`. The values and their names are listed
under `rx_aar` below; `0` and `5` are void in TS 29.214 and raise `ValueError`,
like any value it does not define.

```python
from siphon import diameter, qos

result = await diameter.rx_aar(
    framed_ip=request.source_ip,
    media_components=qos.media_flows_from_sdp(
        offer=request.body, answer=reply.body, direction="orig",
    ),
    # loss of bearer, release of bearer, failed resources allocation
    specific_actions=[2, 4, 9],
)
```

`qos.media_flows_from_sdp` writes two Flow-Descriptions per sub-component,
the uplink flow first. In TS 29.214 §5.3.8 `in` is the uplink flow and `out`
the downlink flow, so the UE is the source of the `in` rule and the
destination of the `out` rule (RFC 6733 §4.3.1, TS 29.212 §5.4.2):

```text
permit in 17 from 192.0.2.2 50000 to 198.51.100.10 30000
permit out 17 from 198.51.100.10 30000 to 192.0.2.2 50000
```

Here `192.0.2.2` is the UE, on the originating and on the terminating leg
alike; `direction=` only says which of the two SDP bodies is the UE's. The
RTCP sub-component follows the same rule one port up. The same list goes to
`sbi.create_session` unchanged, where TS 29.514 defines `fDescs` by the same
clause. A script that writes its own descriptions has to follow the same
convention: siphon sends them as given.

Every component it returns names its Flow-Status, derived per TS 29.213
table 6.2.1 from the offer and the answer together: the answer's port and
direction attribute, except that `a=inactive` in the offer wins (NOTE 5), and
the session-level attribute for a media line without one. A port-0 line comes
back as `removed` with no flows, and `number` is the ordinal of the `m=` line,
so the lines after it keep their numbers. TCP transport and a negotiated
`a=rtcp-mux` are `enabled` whatever the direction. `enabled` is always named:
on an update an absent Flow-Status means unchanged (TS 29.214 §5.3.16), which
would leave a stream resumed from hold gated. N5 gets the same values as
`fStatus`.

Subscribe in the first AAR for a session. Apart from one-time actions such as
ACCESS_NETWORK_INFO_REPORT, a Specific-Action only counts there and then holds
for the life of the Rx session.

For an emergency session pass the service URN of the request as
`service_urn`, for example `"urn:service:sos"`. It goes out as Service-URN,
which tells the PCRF the AF session is an emergency one so it can apply its
emergency policy (TS 29.214 §4.4.1). The AVP holds the URN without its
`urn:service:` (§5.3.23), so the PCRF receives `sos`.

### Mission critical sessions and reservation priority

For an MCPTT or MCVideo call, TS 29.214 annex A.13 and A.15 have the P-CSCF
send the identifier and the priority of the call, so the PCRF can set the PCC
rules of the prioritized service. What the PCRF does with them is its
operator's policy. Three arguments of `rx_aar` carry them:

| Argument | AVP | Value |
|---|---|---|
| `mcptt_identifier` | MCPTT-Identifier (547, 3GPP, TS 29.214 §5.3.45) | The namespace of the call's Resource-Priority header, `"mcpttp"` or `"mcpttq"` (RFC 8101), optionally with the service provider's name |
| `mcvideo_identifier` | MCVideo-Identifier (562, 3GPP, §5.3.45A) | The same for an MCVideo call |
| `reservation_priority` | Reservation-Priority (458, ETSI 13019, ETSI TS 183 017 §7.3.9) | An int from `0` (DEFAULT, the lowest) to `15` (the highest) |

```python
# "Resource-Priority: mcpttp.5"
result = await diameter.rx_aar(
    framed_ip=request.source_ip,
    media_components=components,
    mcptt_identifier="mcpttp",
    reservation_priority=5,
)
```

`reservation_priority` is the priority value of the Resource-Priority header,
unchanged: TS 29.214 §A.13.2 maps the lowest to DEFAULT (0) and the highest to
PRIORITY-FIFTEEN (15). It is the priority of the whole AF session and needs no
identifier beside it. `None` sends no AVP, which the PCRF reads as 0. A value
outside 0..15 raises `ValueError`, anything but an int `TypeError`. An
identifier of `None` or `""` sends none.

All three are accepted on a modification too (`session_id` set). That is how a
priority change, such as a call upgraded to an emergency one by a re-INVITE or
UPDATE, reaches the PCRF (§4.4.2).

An initial AAR with an identifier also carries Supported-Features naming the
MCPTT (bit 17) or MCVideo (bit 22) feature of Feature-List-ID 1, without the
M-bit, since §5.4.1 lets a client use only the features it advertised in the
first request of the session. So pass the identifier on the first AAR. siphon
does not read the features the PCRF answers with. Because Reservation-Priority
is an ETSI AVP, a peer that advertises Rx names ETSI (13019) next to 3GPP in
the Supported-Vendor-Id of its CER and CEA, as TS 29.214 table 5.4.0.1
requires. The three AVPs go out with the V-bit and without the M-bit, as
their tables have it, and are dictionary names for `get_avp`.

`sbi.create_session` takes the same on N5 as `mcptt_id`, `mc_video_id` and
`res_prio`; the same priority int means the same priority there (see
[IMS control](ims.md)).

Every AAR carries Rx-Request-Type: INITIAL_REQUEST, or UPDATE_REQUEST when
`session_id` reuses an existing session (TS 29.214 §4.4.1, §4.4.2). It is sent
without the M-bit, so a PCRF that does not know the AVP skips it. When the Rx
peer has a `destination_host` configured, the AAR carries it as
Destination-Host.

## `diameter` namespace

::: siphon_sdk.mock_module.MockDiameter

## `DiameterRequest`

The inbound request passed to `@diameter.on_request`.

::: siphon_sdk.mock_module.MockDiameterRequest

### Reading AVPs: two tuple orders, and `avps()`

`get_avp` and `iter_avps` hand AVPs out as tuples, and the two shapes differ:

| Where | Shape |
|---|---|
| `iter_avps()`, each top-level AVP | `(code, vendor, value)` |
| the members of a grouped AVP, in the `value` of either call | `(code, value, vendor)` |

The second is the shape `set_avp` takes for a child, so a group read out can be
set back in. A handler that unpacks a member as `code, vendor, value` compares
a value with a vendor id, finds nothing and, typically, refuses every request.
Neither order can change without breaking scripts. `request.avps()` and
`answer.avps()` list the same AVPs as `DiameterAvp` objects instead, with the
fields by name at every level:

```python
for avp in request.avps():
    if avp.name == "Deregistration-Reason" and avp.vendor == 10415:
        reason = {member.name: member.value for member in avp.value}
```

::: siphon_sdk.mock_module.MockDiameterAvp

### AVP flags and AVPs the dictionary does not define

Each `DiameterAvp` carries the flags octet it was received with (`flags`),
and `mandatory` and `vendor_specific` read the M and V bits out of it.
`request.unknown_avps()` lists the AVPs of the request the dictionary does
not define, at the top level and inside the grouped AVPs it does define.

RFC 6733 section 4.1 has a receiver that does not understand an AVP with the
M bit refuse the message, with DIAMETER_AVP_UNSUPPORTED (5001) and the AVP in
a Failed-AVP (section 7.1.5), and has relay and redirect agents let unknown
AVPs through. siphon does not answer 5001 on its own: the same
`@diameter.on_request` path carries relays, and a handler can read an AVP the
dictionary does not define by its code. An end server asks for the answer
instead, naming what it reads beyond the dictionary:

```python
@diameter.on_request("Gx:CCR")
def credit_control(request):
    refusal = request.reject_unsupported_avps(understood=[(4242, 10415)])
    if refusal is not None:
        return refusal
    ...
```

`reject_unsupported_avps` returns `None` when there is nothing to refuse. The
Failed-AVP holds each offending AVP as received; one inside a grouped AVP
comes inside that group, holding it alone, so that the peer can tell where it
was (section 7.5). An unknown AVP without the M bit is not refused.

## Policy AVPs: Gx and Rx

The dictionary holds every AVP of TS 29.212 and TS 29.214 table 5.3.0.1
(Rel-18), and the 3GPP-* attributes of TS 29.061 their re-used tables take
over (3GPP-SGSN-MCC-MNC, 3GPP-User-Location-Info, 3GPP-MS-TimeZone and the
rest), each sent with the M bit its table gives it. So a PCRF sets
Revalidation-Time, 3GPP-PS-Data-Off-Status, Usage-Monitoring-Information,
RR-Bandwidth, RS-Bandwidth, Min-Requested-Bandwidth-DL/UL,
SIP-Forking-Indication or Acceptable-Service-Info by name. Left out are the
four Float32 AVPs (Max-PLR-DL/UL, Desired-Max-Latency/Loss), a type the
dictionary does not encode, and the Gxx, Sd and St AVPs.

## Sy: spending limits (TS 29.219)

A PCRF or PCF script is the Sy client of an online charging system, and an
OCS or CHF script is its server. Sy is application 16777302 with vendor 10415,
advertised in the capabilities exchange the way the other 3GPP applications
are (`Vendor-Specific-Application-Id` with `Vendor-Id` 10415 and the
`Auth-Application-Id`, and `Supported-Vendor-Id` 10415). Name it as `Sy` in a
filter, a `send_request` or `originate` call and `diameter.routes`
(`application: sy`).

| Command | Code | Filter |
|---|---|---|
| Spending-Limit-Request / Answer (SLR, SLA) | 8388635 | `"Sy:SLR"` |
| Spending-Status-Notification-Request / Answer (SNR, SNA) | 8388636 | `"Sy:SNR"` |
| Session-Termination-Request / Answer (STR, STA) | 275 | `"Sy:STR"` |

The AVPs are in the dictionary, all 3GPP vendor-specific and sent with the
flags table 5.3.0.1 gives: Policy-Counter-Identifier (2901),
Policy-Counter-Status (2902), Policy-Counter-Status-Report (2903, grouped),
SL-Request-Type (2904), Pending-Policy-Counter-Information (2905, grouped),
Pending-Policy-Counter-Change-Time (2906, a Time: given as Unix seconds, read
back as the four octets of seconds since 1900 it came in, as every Time AVP is) and
SN-Request-Type (2907, an Unsigned32 bit mask: bit 0 normal request, bit 1
abort session request). All carry M and V except SN-Request-Type, which has
V only. DIAMETER_ERROR_UNKNOWN_POLICY_COUNTERS (5570) and
DIAMETER_ERROR_NO_AVAILABLE_POLICY_COUNTERS (4241) are Experimental-Result
codes.

Sy keeps its session state: neither side sends Auth-Session-State (clause
5.2), and every command names its application with `Auth-Application-Id`
rather than `Vendor-Specific-Application-Id`. `send_request(..., "Sy")` and the
generic answer siphon sends for a request nothing handled follow that, and so
does `request.answer()` on a Sy request, which carries the request's
`Auth-Application-Id`. With `originate` the script lists
`("Auth-Application-Id", 16777302)` itself, as for every application.

The client sends the initial SLR (SL-Request-Type 0), later SLRs (1) and the
final STR on one Sy session. `originate` takes the `session_id`, so every
request after the first is on the session the first opened; a client-mode
peer is named with `peer`:

```python
# PCRF: ask the OCS for two counters, then close the session (clauses 4.5.1, 4.5.3).
session_id = "pcrf.epc.mnc001.mcc001.3gppnetwork.org;1;1"
answer = await diameter.originate("SLR", "Sy", [
    ("Auth-Application-Id", 16777302),
    ("SL-Request-Type", 0),
    ("Subscription-Id", [("Subscription-Id-Type", 1), ("Subscription-Id-Data", "001010000000001")]),
    ("Policy-Counter-Identifier", "gold"),
    ("Policy-Counter-Identifier", "silver"),
], destination_realm="epc.mnc001.mcc001.3gppnetwork.org", peer="ocs", session_id=session_id)
for avp in answer.avps():
    if avp.name == "Policy-Counter-Status-Report":
        report = {member.name: member.value for member in avp.value}

await diameter.originate("STR", "Sy", [
    ("Auth-Application-Id", 16777302),
    ("Termination-Cause", 1),                  # DIAMETER_LOGOUT
], destination_realm="epc.mnc001.mcc001.3gppnetwork.org", peer="ocs", session_id=session_id)
```

`send_request("SLR", "Sy", peer="ocs", **avps)` sends the first SLR the same
way, on a new session, and returns the answer as a dict keyed by snake_case AVP
name: `answer["session_id"]` for the requests after it,
`answer["policy_counter_status_report"]` a dict, or a list of dicts when the
OCS reports several counters, with a group's members nested the same way and
the Time as Unix seconds.

The server answers the SLR from a handler and starts the notifications
itself: an SNR goes to the PCRF on the connection that carried its SLR, in the
Sy session the SLR opened, with the Destination-Host the SLR came from
(clause 5.6.4).

```python
@diameter.on_request("Sy:SLR")
def spending_limit(request):
    answer = request.answer(2001)
    answer.insert_avp("Policy-Counter-Status-Report", [
        ("Policy-Counter-Identifier", "gold"),
        ("Policy-Counter-Status", "VALID"),
    ])
    return answer

@diameter.on_request("Sy:STR")
def final_report(request):
    return request.answer(2001)

# Later, from any handler or task: the counter ran out, and a status change is pending.
answer = await diameter.originate("SNR", "Sy", [
    ("Auth-Application-Id", 16777302),
    ("Policy-Counter-Status-Report", [
        ("Policy-Counter-Identifier", "gold"),
        ("Policy-Counter-Status", "EXHAUSTED"),
        ("Pending-Policy-Counter-Information", [
            ("Policy-Counter-Status", "VALID"),
            ("Pending-Policy-Counter-Change-Time", 1767225600),
        ]),
    ]),
    ("SN-Request-Type", 1),
], destination_realm="epc.mnc001.mcc001.3gppnetwork.org",
   destination_host="pcrf.epc.mnc001.mcc001.3gppnetwork.org",
   session_id=session_id)
```

To end a Sy session from the OCS, send the SNR with `("SN-Request-Type", 2)`
(bit 1, Abort Session Request) when the PCRF agreed to the ASR feature in the
Supported-Features of the first SLR and SLA (feature bit 0 of Feature-List-ID
1, clause 5.1.6); the PCRF answers it and sends the STR. siphon does not
negotiate the feature or hold the session: the script does.

`scripts/validate_diameter_originate.sh` reads the SLR, both SNRs and the STR
back with Wireshark's Diameter dissector.

## `DiameterAnswer`

The value a handler returns via `request.answer(...)` / `request.reject(...)`.

::: siphon_sdk.mock_module.MockDiameterAnswer


### Reauthorization on a serving connection

```python
code = await diameter.reauthorize(peer, session_id, destination_host,
                                  destination_realm, application,
                                  tenant="default", timeout_ms=5000, **avps)
```

Sends a Re-Auth-Request (command 258, R and P bits set) to a client on the
existing connection that carried that client's requests, for example an RFC 8506
section 5.5 credit reauthorization (`"Ro"`), a TS 29.212 Gx RAR (`"Gx"`) or a
TS 29.214 Rx RAR (`"Rx"`). `application` is an application name as
`send_request` takes it; an unknown name raises `ValueError`. The header
Application-Id and the Auth-Application-Id AVP both carry that application, and
Re-Auth-Request-Type is AUTHORIZE_ONLY (0). Session-Id is the supplied one and
goes first, then Origin-Host and Origin-Realm of the serving connection,
Destination-Host and Destination-Realm.

Extra keyword arguments are application AVPs, encoded the way `send_request`
encodes them and appended after those, so a Gx RAR can carry Event-Trigger or
Charging-Rule-Install and an Rx RAR its Specific-Action:

```python
await diameter.reauthorize("local-pcef", session_id, "pcef.example", "example",
                           "Gx", event_trigger=2)
```

Passing one of the AVPs the request sets itself (`session_id`, `origin_host`,
`origin_realm`, `destination_host`, `destination_realm`, `auth_application_id`,
`re_auth_request_type`) raises `ValueError`, as does an empty identity.

Returns the RAA Result-Code as an int. A missing or closed connection, or a
timeout, raises `RuntimeError`; callers should keep their pending notification
and retry. For credit control a 2001 or 2002 RAA only acknowledges the request;
the client's next CCR carries the actual credit update.

The connection is looked up by tenant, configured peer name and the client's
Origin-Host. A connection becomes reachable for an Origin-Host once a request
from that host has arrived on it, on a listener connection (`diameter.listen`)
or an outbound serving connection. A relay can carry requests from several
clients over one connection, so one connection can serve several Origin-Hosts.
The entries are dropped when the connection ends, and a newer connection for the
same client replaces an older one. Client-mode peers under `diameter.peers` are
never used here; reach those with `send_request(peer=...)`.


### Relaying to a directly connected peer

```python
peer = diameter.peer_for_host(host, tenant="default")
```

The open connection to the peer whose Origin-Host is `host`, as a peer
`req.forward_to` takes, or `None`. Every connection of a Diameter server is
listed, whichever side opened it: a backend in `servers`, an upstream in
`connect_to`, a client that dialled in. A peer is listed by the Origin-Host
it gave in its CER or CEA, from the moment the connection opens, compared
without regard to case; the entry goes when the connection ends, and a newer
connection of the same peer replaces an older one.

A relay sends a request whose Destination-Host is a directly connected peer
to that peer, and routes by realm otherwise (RFC 6733 section 6.1.6). Most
requests an HSS, an OCS or a PCRF originates name their Destination-Host:
an S6a Cancel-Location towards the MME that holds the subscriber, a Cx
Registration-Termination towards the S-CSCF, an S6c Alert-Service-Centre
towards the SMSC.

```python
@diameter.on_request
async def handle(req):
    if req.dest_host:
        peer = diameter.peer_for_host(req.dest_host, tenant=req.peer.tenant)
        if peer is not None:
            return await req.forward_to(peer)
    ...  # the route table, by realm and application
```

`forward_to` appends a Route-Record with the identity of the peer the
request came from, `request.peer.host` (the Origin-Host of its CER or CEA),
and answers 3005 when a Route-Record already holds this node's own identity
or the one given as `identity=` (RFC 6733 sections 6.1.7 and 6.1.9). An
answer it makes for a next hop that is gone (3002) or silent (3004) carries
the Hop-by-Hop and End-to-End Identifiers the request came with.

Either end of a connection may send requests (RFC 6733 section 2.1). A
request a backend sends on a connection this node opened to it (`servers`)
goes to `@diameter.on_request` like any other, so an HSS behind a relay can
reach the MMEs and S-CSCFs that are the relay's clients.

### Requests this node originates

```python
answer = await diameter.originate(command, application, avps, destination_realm,
                                  destination_host=None, peer=None,
                                  session_id=None, tenant="default",
                                  proxiable=True, timeout_ms=10000)
```

Sends a request this node starts on a connection it already has, and awaits
its answer. A node in server mode needs it for the procedures that begin at
the server: an HSS's Cancel-Location, Insert-Subscriber-Data,
Delete-Subscriber-Data and Reset towards an MME (TS 29.272 clauses 5.2.1.2,
5.2.2.1, 5.2.2.2 and 5.2.4.1), or an Alert-Service-Centre over S6c
(TS 29.338 clause 5.2.2). The same call serves a PCRF's Rx Abort-Session
and Re-Auth towards the P-CSCF and Gx Re-Auth towards the PCEF (TS 29.214,
TS 29.212), an HSS's Cx Registration-Termination and Sh Push-Notification
(TS 29.229, TS 29.329), and a client's Gx Credit-Control.

`command` is a name as `send_request` takes it (`"CLR"`,
`"Insert-Subscriber-Data"`) or a command code (`322` for the S6a Reset,
whose acronym `RSR` is the S6c Report-SM-Delivery-Status). `application`
is an application name; it goes in the header. The R bit is set, and the P
bit unless `proxiable=False`.

The request starts with Session-Id (`session_id`, or a new one of the
connection's identity), Origin-Host and Origin-Realm of the connection,
Destination-Host when given and Destination-Realm. `avps` follow in their
order: each a `(code_or_name, value)`, `(code_or_name, value, vendor)` or
`(code_or_name, value, vendor, mandatory)` tuple, the shape `set_avp` takes
for the members of a group, and a list as value for a grouped AVP. An AVP
can repeat. `mandatory` sets or clears the M bit the dictionary would give,
for an AVP whose table marks it "must not" that the dictionary does not
know. Auth-Session-State and Vendor-Specific-Application-Id are the
caller's to add or leave out, as are Auth-Application-Id,
Re-Auth-Request-Type and CC-Request-Type / CC-Request-Number. Passing one
of the envelope AVPs raises `ValueError`.

A value is checked against the dictionary type before anything is sent: a
list for an AVP that is not grouped, a str or int for a grouped one, a
number out of range, text for a number, a vendor that is not an int or
`None`, or a `mandatory` that is not a bool raises `TypeError`. Bytes stay
accepted for a grouped AVP, as `get_avp` hands back one it could not
decode.

A request of an existing session passes its `session_id` and carries
that one Session-Id and no other: a PCRF's RAR and ASR on the session
its AAR or CCR-I opened, and a client's CCR-U and CCR-T with the
CC-Request-Number it counts.

```python
# PCRF: install a PCC rule on the Gx session the PGW opened (TS 29.212 5.6.4).
answer = await diameter.originate("RAR", "Gx", [
    ("Auth-Application-Id", 16777238),
    ("Re-Auth-Request-Type", 0),
    ("Event-Trigger", 2),
    ("Event-Trigger", 13),
    ("Charging-Rule-Install", [
        ("Charging-Rule-Definition", [
            ("Charging-Rule-Name", b"ims-voice"),
            ("Flow-Information", [("Flow-Description", b"permit out 17 from 198.51.100.20 50000 to 198.51.100.7 40000"),
                                  ("Flow-Direction", 1)]),
            ("Flow-Information", [("Flow-Description", b"permit out 17 from 198.51.100.7 40000 to 198.51.100.20 50000"),
                                  ("Flow-Direction", 2)]),
            ("QoS-Information", [("QoS-Class-Identifier", 1),
                                 ("Allocation-Retention-Priority", [("Priority-Level", 2)])]),
        ]),
    ]),
], destination_realm="epc.mnc001.mcc001.3gppnetwork.org",
   destination_host=gx_session.origin_host, session_id=gx_session.session_id)
```

```python
answer = await diameter.originate("CLR", "S6a", [
    ("Vendor-Specific-Application-Id", [("Vendor-Id", 10415),
                                        ("Auth-Application-Id", 16777251)]),
    ("Auth-Session-State", 1),
    ("User-Name", "001010000000001"),
    (1420, 2, 10415),                                  # Cancellation-Type
    (1638, (2).to_bytes(4, "big"), 10415, False),      # CLR-Flags, no M bit
], destination_realm="epc.mnc001.mcc001.3gppnetwork.org",
   destination_host="mme1.epc.mnc001.mcc001.3gppnetwork.org")
if answer.result_code == 2001: ...
```

The connection: with `peer`, the serving connection of that configured
entry that carried requests from `destination_host`, else the tenant's relay
backend of that name, else the client-mode peer of that name
(`diameter.peers`). Client-mode peers belong to the node, not to a tenant,
so only `tenant="default"` reaches them: a PCEF's Gx CCR to its PCRF is
`originate("CCR", "Gx", ..., peer="pcrf")`. Without, the serving connection that
last carried a request from `destination_host`, else one of an agent that
relayed requests from `destination_realm`, which routes on to the host
(RFC 6733 §6.1.5). A request it relayed carries Route-Record, which is how
an agent is told from a direct peer. Another direct peer of the realm is not
the host and is never used for it: with no connection to the host and no
agent, nothing is sent and `diameter.UnableToDeliver` is raised
(DIAMETER_UNABLE_TO_DELIVER, RFC 6733 §6.1). Without `destination_host`,
any connection that carried a request from a node of `destination_realm`.
A serving connection becomes reachable once a request from that host or
realm has arrived on it (`diameter.listen` or `connect_to`). All scoped to
`tenant`.

Resolves to a `DiameterAnswer` (`result_code`, `experimental_result_code`,
`get_avp`, `avps()`), whatever its result: a negative answer is told from a
failure to get one. `experimental_result_code` is the code inside
Experimental-Result, where the 3GPP applications put the ones they define
(5001 DIAMETER_ERROR_USER_UNKNOWN of TS 29.229, for one), and `None` when
the answer carries a Result-Code. No open connection raises `LookupError`
(`diameter.UnableToDeliver`, a subclass, for a `destination_host`) and
nothing is sent; no answer within `timeout_ms` raises `TimeoutError`; a connection that
closes before the answer raises `ConnectionError`. siphon does not resend:
the script decides whether to repeat.

`scripts/validate_diameter_originate.sh` reads the requests built from these
AVP lists back with Wireshark's Diameter dissector: Cx RTR, Sh PNR, Rx ASR
and RAR, Gx RAR with a rule installation, Gx CCR-I, -U and -T on one
session, S6a CLR, IDR and DSR, and the Sy SLR, SNR and STR.

### DNS address groups

Set `all_addresses: true` on an entry in `diameter.peers`, `diameter.servers`,
or `diameter.tenants.<tenant>.servers` to connect to every address returned for
its host, for example a Kubernetes headless Service. The default is `false`,
which preserves the single-connection behavior. `diameter.resolve_interval`
sets the refresh period in seconds (default `30`; zero uses one second).
New addresses get independent reconnect loops; removed addresses are shut down
and deregistered. A DNS error retains the current members until a later refresh.

Each member is registered and reported in logs and metrics as `<name>@<address>`,
for example `dra@192.0.2.7`. The original name remains usable in routes,
`send_request(peer=...)`, and `diameter.peer_pool(["dra"])`. Only OPEN members
are eligible. Requests rotate round-robin within each group, while the route
or pool algorithm still selects among its configured peer names. Session
failover lists include every open member. Sticky pool picks bind the session
to a specific member and select another when it goes down. Pool picks expose
the member name. Backend members also serve inbound requests and remain
available through `diameter.peer_for_host` using their advertised Origin-Host.

### Disconnecting a connection

siphon takes a connection down the way RFC 6733 section 5.4 describes: a
Disconnect-Peer-Request, the answer, then the close. On SIGTERM it sends every
open connection, of every kind (`peers`, `servers`, `connect_to` and the
clients of the listener), a DPR with Disconnect-Cause `REBOOTING`, after the
drain and the charging stops, and waits for the answers for up to
`diameter.disconnect_timeout_ms` (default `1000`; all connections at once, so
a dead peer costs one bound, not one each). When a DNS group drops a member the
DPR carries `DO_NOT_WANT_TO_TALK_TO_YOU`. A connection that went this way is
not dialled again by this node.

A DPR from a peer is answered with a DPA, after which the connection closes
and the dialling loop applies the cause: `REBOOTING` redials on the ordinary
schedule, `BUSY` waits at least `reconnect_delay_max` seconds before the next try, and
`DO_NOT_WANT_TO_TALK_TO_YOU` leaves the peer alone for five minutes.

### Reconnecting, and the state of a peer

A peer that is not reachable is dialled with exponential backoff: the first
retry after `reconnect_delay` seconds (default `5`), then twice as long each
time up to `reconnect_delay_max` (default `60`). Every wait is drawn from the
upper 70 % of its nominal value, so nodes restarted together do not dial in
step. A completed capabilities exchange starts the schedule over. `peers`,
`servers` and `connect_to` entries each take `reconnect_delay`,
`reconnect_delay_max` and `watchdog_interval`; `diameter.*` holds the defaults
(`servers` and `connect_to` entries used to ignore them).

The watchdog follows the state machine of RFC 3539 section 3.4.1. Every
`watchdog_interval` seconds (default `30`) a connection that has had no
message from its peer sends a Device-Watchdog-Request.

| State | Meaning |
|---|---|
| `OKAY` | Takes requests. Any message from the peer proves it alive. |
| `SUSPECT` | A watchdog went unanswered for an interval. The requests waiting on this peer fail at once, so the caller can send them to another peer (see "Retrying on another peer"), and no new request is sent to it. A watchdog answer brings it back to `OKAY`; another silent interval closes the connection. |
| `REOPEN` | A connection that follows a failure. The peer must answer `reopen_watchdog_answers` watchdogs (default `3`, per peer or `diameter.reopen_watchdog_answers`; `0` skips it) before it is `OKAY` and takes requests. A missed one closes the connection. |
| `DOWN` | The connection is closed. |

A peer that goes away with a DPR, or that this node disconnected, comes back
without REOPEN only when it said it was rebooting; one that just dropped, or
stopped answering, is in REOPEN on its next connection. Detecting a dead peer
takes two to three watchdog intervals, as the RFC has it; lower
`watchdog_interval` for faster failover.

### Originating from a chosen address

`source_address` on an entry of `diameter.peers`, `servers` or `connect_to`
(an IP address, any port) makes the connection to that peer originate from it:
the socket is bound to the address before it connects, over TCP and, in a
build with the `sctp` feature, SCTP. Use it on a host with several addresses
where the one the peer expects is not the default route's. The address must
be of the family of the peer's. Unset, the kernel chooses as before.

### Overload control (DOIC, RFC 7683)

siphon implements the loss algorithm of the Diameter Overload Indication
Conveyance as a reacting node, as a reporting node, and, always, as a relay.
Nothing is sent or acted on unless `diameter.overload` is configured.

```yaml
diameter:
  overload:
    reacting:
      action: divert          # reject (default) | divert
    reporting:
      validity: 30            # OC-Validity-Duration of a report, seconds
      pending_requests:       # optional built-in load source
        start: 200            # no reduction up to this many requests in service
        full: 1000            # max_reduction from here
        max_reduction: 80     # percent, default 100
      admission_limit: 1200   # optional: answer 3004 without the script above this
    agent: false              # DOIC agent for forward_to (see "Agent")
```

**Reacting node.** Every request this node originates carries
OC-Supported-Features with the loss algorithm (OLR_DEFAULT_ALGO). An answer
with an OC-OLR (Sequence-Number, Report-Type host or realm,
Reduction-Percentage, Validity-Duration) makes it abate that share of the
requests it sends towards the reporting node, for that application: each
request is abated with the probability of the reduction percentage. Host
reports match the peer the request is sent to and its Destination-Host, realm
reports the Destination-Realm. A report ends when its validity runs out or a
newer sequence number asks for 0 percent (or 0 seconds); an older or repeated
sequence number is ignored. A request that is abated fails with
DIAMETER_TOO_BUSY (3004) where it is made (`action: reject`), or is sent to
another peer of its route and fails with 3004 only when there is none
(`action: divert`, see "Retrying on another peer"). A request this node
relays is never abated here and never gains OC-Supported-Features, unless the
node is an agent (below).

**Reporting node.** An answer to a request that advertised the loss algorithm
carries OC-Supported-Features, and, while there is overload to report, an
OC-OLR with Report-Type host. The load comes from two sources and the larger
counts: the application, with `diameter.set_overload(reduction_percentage,
validity_secs=None)` (0 ends it; returns `False` when `reporting` is not
configured), and, when `pending_requests` is configured, the number of
inbound requests being served, scaled linearly from `start` to `full`. A
change of reduction takes a new sequence number (seeded from the clock, so a
restart does not repeat numbers); the same report repeats within its validity
and is renewed when half of it is gone; the end of an overload is reported once
with no reduction. A requester that did not advertise DOIC gets its answer
unchanged.

**Admission limit.** `reporting.admission_limit` is a limit on the requests in
service. A request that arrives while more than that many are in service (the
new one counts) is answered DIAMETER_TOO_BUSY (3004) from the receive path: no
job is queued on the Python executor and no handler runs, so shedding costs a
parse and a write, not an executor slot. The answer carries OC-Supported-Features
and an OC-OLR for a requester that advertised DOIC, always: shedding raises the
reported reduction at once to at least the share that brings the requests in
service back under the limit (rounded up to 10 percent), raises it by one step
when shedding goes on although it is in force (at most once per 2 s), and lets
it fall a step per 2 s without a shed, after which the end is reported once.
It combines with the other sources as the largest. `siphon_diameter_overload_abated_total{node="admission_limit"}` counts the shed
requests. It needs `reporting` to be configured.

A request that arrives while the connection's queue towards the handlers is full
(32 requests, or `admission_limit` when that is larger) is answered the same
way, counted under `node="dispatch_queue"`, and one that arrives when nothing
serves the connection any more is answered DIAMETER_UNABLE_TO_DELIVER (3002).
No request is dropped without an answer.

**Agent.** With `diameter.overload.agent: true` a node that relays with
`req.forward_to(peer)` is a DOIC agent (RFC 7683 section 5.3) for the realm
behind it, instead of a transparent relay:

- A relayed request towards a backend whose host report is in force is abated
  with the probability of the reduction and sent to the open member of the pool
  with the smallest reduction instead (the retry of "Retrying on another peer",
  which an agent always applies to an abated request, whatever `diameter.retry`
  and `reacting.action` say). When every backend abates it the client gets
  DIAMETER_TOO_BUSY (3004).
- The host reports of the backends stop here. The answer carries the agent's
  own OC-OLR with Report-Type realm (REALM_REPORT, 1) for the Origin-Realm of
  the answer, which is the key a client that sets Destination-Realm and has no
  Destination-Host abates by. Its reduction is what the realm lacks of its
  capacity: every member of the pool counts as one, a backend that reports `r`
  percent offers `100 - r`, a member that is down offers nothing, and the
  reduction is 100 minus the mean offer (three backends, one down and none
  reporting: 33). The sequence number changes when the reduction does, is
  repeated within the validity (`reporting.validity`, 30 s without it) and
  renewed at half of it; the end is reported once with 0.
- A request whose client did not advertise DOIC is sent to the backends with
  OC-Supported-Features, so they report; the agent acts on it, and the client is
  told nothing: its answer has no OC-* AVP.

Capacity is not weighted: members count equally, whatever the pool's selection
strategy. Reports are kept per application.

**Relay.** Without `agent: true` a relay passes OC-* AVPs through unchanged
(RFC 7683 section 5.2.3): the OC-Supported-Features of a request reach the node
behind it, the OC-OLR of an answer reaches the requester, and `forward_to`
neither adds, reads nor abates any of it. Clients that cannot hear a backend's
report are then shed by the usual 3004 and 3002.

Metrics: `siphon_diameter_overload_abated_total{node}`,
`siphon_diameter_overload_reduction_percent{role,node}` (`reacting` per
reporting node, `reporting` for this node, `agent` per realm),
and
`siphon_diameter_overload_olr_total{direction}`.
`scripts/validate_diameter_overload.sh` reads the encoding back with
Wireshark's dissector.

### Retrying on another peer

A request that a peer could not serve may be sent once to another open peer of
its route: when the answer is DIAMETER_TOO_BUSY (3004) or
DIAMETER_UNABLE_TO_DELIVER (3002), when none comes in time, or when the
connection is lost under it (including a peer that went SUSPECT, which fails
what waits on it at once). One retry, never a loop: the outcome of the second
peer is the outcome. Each attempt carries the Hop-by-Hop Identifier of the peer
it goes to; the Session-Id and End-to-End Identifier stay.

Repeating a request is safe only for some, so nothing is retried without an
entry in `diameter.retry`:

```yaml
diameter:
  retry:
    - application: s6a                 # per application
      commands: [AIR, ULR]             # optional: only these
      on: [too_busy, unable_to_deliver, timeout]   # optional, default all three
    - application: ro                  # no commands: every command that is safe to repeat
```

An entry that lists no commands leaves out the ones that change state at the
peer: accounting (ACR), credit control (CCR), re-auth (RAR), abort (ASR) and
session termination (STR); they are retried only when an entry names them. A
timeout is the least safe trigger, because the first peer may have served the
request: leave `timeout` out of `on` for anything that must not run twice.
A request that overload control abated (`action: divert`) was never sent, so it
is diverted whatever it is.

Where it applies: `req.forward_to(peer)` retries to the other open members of
the pool the peer was picked from (`diameter.peer_pool(...).pick_*`), and
`diameter.send_request` without `peer=` retries to the other connected peers,
unless the request names a Destination-Host. The typed helpers
(`cx_*`, `sh_*`, `rf_*`, `ro_*` and the rest) do not retry: they keep the
failover their own sessions have. `siphon_diameter_retries_total{reason}`
counts the retries. A request sent to an alternate peer carries the T
(potentially retransmitted) flag (RFC 6733 sections 5.5.4 and 6.1.8), with the
End-to-End Identifier unchanged and a fresh Hop-by-Hop Identifier.

A script that fails over by itself (for example a DRA that walks its own peer
order per subscriber) sets the flag with `req.forward_to(peer,
retransmitted=True)`; the default `False` sends the request as it came.

## Non-3GPP access: SWx, S6b and SWm

TS 29.273 V18.6.0 clauses 7–9 define SWm (16777264), SWx
(16777265), and S6b (16777272). Configure `swm`, `swx`, or `s6b` in
`diameter.routes[].application` or a listening node's `applications`.
Capabilities advertise these as vendor 10415 authentication applications.
SWx messages carry Vendor-Specific-Application-Id and Auth-Session-State=1.
SWm/S6b requests use Auth-Application-Id and keep their session identity.

The script owns subscriber storage, authentication-vector generation, and
session lifecycle. AVPs, including nested APN profiles, are available by name.
`get_avp` returns binary fields as bytes; `set_avp` and `insert_avp` take
lists of `(name, value)` tuples for grouped fields. `insert_avp` preserves
repeated authentication vectors and APN configurations.

An HSS answers `SWx:MAR` and `SWx:SAR` through `on_request`. For EAP-AKA,
SIP-Authenticate is the 16-byte RAND followed by the 16-byte AUTN;
SIP-Authorization is XRES, Confidentiality-Key is CK and Integrity-Key is IK.
Generate the vector in the subscriber authentication implementation before
building the answer:

```python
from siphon import diameter

@diameter.on_request("SWx:MAR")
def authentication(req):
    vector = subscriber_vector(req.get_avp("User-Name"))
    answer = req.answer(2001)
    answer.set_avp("User-Name", req.get_avp("User-Name"))
    answer.set_avp("SIP-Number-Auth-Items", 1)
    answer.insert_avp("SIP-Auth-Data-Item", [
        ("SIP-Item-Number", 1),
        ("SIP-Authentication-Scheme", "EAP-AKA"),
        ("SIP-Authenticate", vector.rand + vector.autn),
        ("SIP-Authorization", vector.xres),
        ("Confidentiality-Key", vector.ck),
        ("Integrity-Key", vector.ik),
    ])
    return answer

@diameter.on_request("SWx:SAR")
def registration(req):
    # Persist registration or gateway identity before acknowledging it.
    assignment = req.get_avp("Server-Assignment-Type")
    profile = update_subscriber(req.get_avp("User-Name"), assignment, req)
    answer = req.answer(2001)
    answer.set_avp("User-Name", req.get_avp("User-Name"))
    if profile is not None:
        answer.set_avp("Non-3GPP-User-Data", profile)
    return answer
```

`subscriber_vector` and `update_subscriber` above are application functions.
A complete ordinary Non-3GPP-User-Data profile contains Non-3GPP-IP-Access,
Non-3GPP-IP-Access-APN, Context-Identifier, and at least one APN-Configuration.
For example:

```python
profile = [
    ("Non-3GPP-IP-Access", 0),
    ("Non-3GPP-IP-Access-APN", 0),
    ("Context-Identifier", 1),
    ("APN-Configuration", [
        ("Context-Identifier", 1), ("PDN-Type", 0),
        ("Service-Selection", "internet"),
    ]),
]
```

Server-Assignment-Type additionally defines AAA_USER_DATA_REQUEST=12,
PGW_UPDATE=13 and RESTORATION=14. The non-3GPP RAT-Type values are WLAN=0,
VIRTUAL=1, TRUSTED-N3GA=2, WIRELINE=3, WIRELINE-CABLE=4 and WIRELINE-BBF=5.
AN-Trusted is TRUSTED=0 or UNTRUSTED=1. Non-3GPP-IP-Access and
Non-3GPP-IP-Access-APN use 0 for allowed/enabled and 1 for barred/disabled.
Emergency-Services bit 0 requests an emergency PDN connection.

The HSS can initiate RTR and PPR on the connection to the serving AAA host:

```python
rta = await diameter.swx_rtr(imsi, realm, aaa_host, reason_code=0)
ppa = await diameter.swx_ppr(imsi, profile, realm, aaa_host)
```

Both return a `DiameterAnswer`; inspect `.result_code` and
`.get_avp("Experimental-Result")`. RTR includes Deregistration-Reason;
PPR includes Non-3GPP-User-Data. PPR clears PXY as its request ABNF specifies.
Empty profile lists support the profile-removal procedure.

A PGW authorizes a session on S6b, then uses the same Session-Id for STR:

```python
aaa = await diameter.s6b_aar(imsi, realm, peer="aaa", avps=[
    ("Service-Selection", "internet"),
    ("MIP6-Feature-Vector", 1 << 8),
])
if aaa.result_code == 2001:
    session_id = aaa.get_avp("Session-Id")
    timeout = aaa.get_avp("Session-Timeout")
    configuration = aaa.get_avp("APN-Configuration")
    # Retain this session until termination is required.
    sta = await diameter.s6b_str(session_id, imsi, realm, peer="aaa")
```

`auth_request_type` defaults to AUTHORIZE_ONLY (2); `termination_cause`
defaults to DIAMETER_LOGOUT (1). `s6b_aar(session_id=...)` reuses a session
following RAR. All four helpers accept `avps`, `peer`, `tenant`, and
`timeout_ms`; optional `session_id` is available except on STR, where it is
required. S6b helpers accept optional `destination_host`. Routing and
exceptions follow `diameter.originate`, including serving connections and
explicit configured peers. S6b calls without a host or peer also use the
configured `s6b` route in the default tenant. Reserved envelope AVPs cannot
be supplied again.

```python
@diameter.on_request("S6b:ASR")
def abort(req):
    # Arrange session termination and an STR after acknowledging the ASR.
    schedule_session_termination(req.get_avp("Session-Id"))
    return req.answer(2001)

@diameter.on_request("S6b:RAR")
def reauthorize(req):
    # Arrange a new AAR on this session after returning the RAA.
    schedule_authorization(req.get_avp("Session-Id"))
    return req.answer(2001)
```

The scheduling functions above belong to the application. Unknown sessions
should receive 5002. SWm uses `SWm:DER`, `SWm:AAR`, `SWm:STR`, `SWm:ASR`, and
`SWm:RAR` handlers; EAP-Payload, EAP-Reissued-Payload and EAP-Master-Session-Key
are binary AVPs. `diameter.originate` supports every command with explicit
AVPs and session identity; `send_request` also recognizes the three application
names and DER/DEA. Grouped kwargs accept dictionaries, and Address kwargs
accept IPv4 or IPv6 strings.

The dictionary uses Access-Network-Info code 1526, as defined in clause
5.2.3.24; table 8.2.3.0/1 prints 1524, which is SSID. It follows the supplied
specification's mandatory M bits for Non-3GPP-IP-Access and
Non-3GPP-IP-Access-APN, despite differing flags in older dissector dictionaries.
Mobile-Node-Identifier follows the specification's OctetString type.
Trust-Relationship-Update is left unimplemented: table 9.2.3.1.1/1 lists
1515, but its referenced clause 9.2.3.1.4 is void and the installed dictionary
reserves that code.

`scripts/validate_diameter_non3gpp.sh` checks literal ABNF fixtures,
script-generated requests and answers, and CER/CEA using an independent
Diameter dissector. This covers encoding and dispatch, not live-network
interoperability or EAP/AKA cryptography.
