"""The scenario matrix. Each case is independent: `run.py --case <name>`."""
import json
import os
import subprocess
import sys
import time

import harness
import oracle_sip
import pcapio
import rig
import sipp_gen
from harness import call_env, siphon_config
from rig import SIPHON_IP, UAC_IP, UAS_IP

REGISTRY = []

TRANSPORTS = {"udp": ("udp",), "tcp": ("udp", "tcp"), "tls": ("udp", "tls"), "ws": ("udp", "ws")}


def case(name):
    def register(fn):
        REGISTRY.append((name, fn, (fn.__doc__ or "").strip().splitlines()[0] if fn.__doc__ else ""))
        return fn
    return register


def check_folders(ctx, per_file, t0, t1):
    for relative in per_file:
        ok, detail = harness.folder_ok(ctx, relative, (t0, t1))
        ctx.check(f"{os.path.basename(relative)} is in the UTC day/hour folder", ok, detail)


def basic_sip_case(ctx, mode, default, capture="", transport="udp", leg_transport=None, uac_xml=None, uas_xml=None,
                   calls=1, expect_files=None, config_hook=None, env_extra=None, **verify):
    if expect_files is None:
        expect_files = calls * (2 if mode == "b2bua" else 1)
    ctx.start_wire_capture()
    config = siphon_config(ctx, mode=mode, default=default, transports=TRANSPORTS[transport])
    if config_hook:
        config_hook(config)
    ctx.start_siphon(config, env=dict(call_env(capture), **(env_extra or {})))
    leg = leg_transport or ("tcp" if transport == "tcp" else "udp")
    harness.run_uas(ctx, leg, xml=uas_xml, calls=calls)
    t0 = time.time()
    uac = harness.run_uac(ctx, transport if transport in ("udp", "tcp", "tls") else "udp", xml=uac_xml, calls=calls,
                          leg_transport=leg)
    ctx.check("SIPp UAC exit 0", uac.returncode == 0, f"rc={uac.returncode}")
    harness.settle_spool(ctx, expect_final=expect_files)
    t1 = time.time()
    ctx.stop_wire_capture()
    per_file, wire = harness.verify_sip(ctx, expect_files=expect_files, **verify)
    check_folders(ctx, per_file, t0, t1)
    return per_file, wire


# ------------------------------------------------------------------ transports

@case("sip_b2bua_udp_default_sip")
def _(ctx):
    """B2BUA over UDP, capture.default=sip."""
    basic_sip_case(ctx, "b2bua", "sip")


@case("sip_proxy_udp_default_sip")
def _(ctx):
    """Proxy over UDP, capture.default=sip."""
    basic_sip_case(ctx, "proxy", "sip")


@case("sip_b2bua_tcp_default_sip")
def _(ctx):
    """B2BUA over TCP on both legs."""
    basic_sip_case(ctx, "b2bua", "sip", transport="tcp")


@case("sip_proxy_tcp_default_sip")
def _(ctx):
    """Proxy over TCP on both legs."""
    basic_sip_case(ctx, "proxy", "sip", transport="tcp")


@case("sip_b2bua_udp_caller_tcp_callee")
def _(ctx):
    """B2BUA: caller on UDP, callee leg dialled over TCP (outbound TCP pool connection)."""
    basic_sip_case(ctx, "b2bua", "sip", transport="udp", leg_transport="tcp")


@case("sip_b2bua_tcp_caller_udp_callee")
def _(ctx):
    """B2BUA: caller on TCP, callee leg over UDP (inbound TCP flow only)."""
    basic_sip_case(ctx, "b2bua", "sip", transport="tcp", leg_transport="udp")


def tls_case(ctx, mode):
    ctx.start_wire_capture()
    config = siphon_config(ctx, mode=mode, default="sip", transports=TRANSPORTS["tls"])
    ctx.start_siphon(config, env=call_env())
    harness.run_uas(ctx, "udp")
    t0 = time.time()
    uac = harness.run_uac(ctx, "tls", leg_transport="udp")
    ctx.check("SIPp UAC (TLS) exit 0", uac.returncode == 0, f"rc={uac.returncode}")
    harness.settle_spool(ctx, expect_final=2 if mode == "b2bua" else 1)
    ctx.stop_wire_capture()
    tls_port = ctx.siphon_tls_port
    per_file, wire = harness.verify_sip(ctx, expect_files=2 if mode == "b2bua" else 1, tls_ports=(tls_port,), encrypted_ports=(tls_port,))
    check_folders(ctx, per_file, t0, time.time())
    # the TLS leg: the wire is ciphertext, so the reference is what SIPp sent and received
    trace = oracle_sip.sipp_trace_messages(ctx.path("uac.msg.log"))
    spool = [m for msgs in per_file.values() for m in msgs if tls_port in (m.sport, m.dport)]
    expected = [(direction, raw.replace(b"\r\n", b"\n")) for direction, raw in trace]
    actual = []
    for message in spool:
        direction = "sent" if message.sport == ctx.uac_port else "received"
        actual.append((direction, message.raw.replace(b"\r\n", b"\n")))
    ctx.check("TLS leg: spool messages equal SIPp's own sent/received log, in order, with direction",
              expected == actual, f"SIPp saw {len(expected)}, spool has {len(actual)}; first diff: {_first_diff(expected, actual)}")
    ctx.check("TLS leg: spool addresses are the real client and listener",
              all({(m.src, m.dst) == (UAC_IP, SIPHON_IP) or (m.src, m.dst) == (SIPHON_IP, UAC_IP) for m in spool}) and
              all({m.proto == "tcp" for m in spool}), "")
    tls_frames = [f for f in pcapio.read_frames(ctx.wire_path) if f.proto == "tcp" and tls_port in (f.sport, f.dport)]
    data = [f for f in tls_frames if f.payload]
    ctx.check("TLS leg: wire flow exists between the same ports and carries ciphertext only",
              bool(data) and all(f.payload[0] in (0x14, 0x15, 0x16, 0x17) for f in data) and
              not any(b"INVITE" in f.payload for f in data),
              f"{len(tls_frames)} TCP frames on the TLS port")
    ports_ok = bool(data) and {(f.sport, f.dport) for f in data} <= {(ctx.uac_port, tls_port), (tls_port, ctx.uac_port)}
    ctx.check("TLS leg: wire client port equals SIPp's -p port", ports_ok, f"{sorted({(f.sport, f.dport) for f in data})}")
    if spool and data:
        lo, hi = min(f.ts for f in tls_frames), max(f.ts for f in tls_frames)
        ctx.check("TLS leg: spool timestamps lie inside the wire flow's lifetime (+-50 ms)",
                  all(lo - 0.05 <= m.ts <= hi + 0.05 for m in spool), f"flow {lo:.3f}..{hi:.3f}")


def _first_diff(expected, actual):
    for index, (left, right) in enumerate(zip(expected, actual)):
        if left != right:
            return f"#{index}: SIPp {left[0]} {left[1][:60]!r} vs spool {right[0]} {right[1][:60]!r}"
    return "length only" if len(expected) != len(actual) else "none"


@case("sip_b2bua_tls_default_sip")
def _(ctx):
    """B2BUA, caller leg over TLS (wire is ciphertext, SIPp log is the reference)."""
    tls_case(ctx, "b2bua")


@case("sip_proxy_tls_default_sip")
def _(ctx):
    """Proxy, caller leg over TLS."""
    tls_case(ctx, "proxy")


def ws_case(ctx, mode):
    ctx.start_wire_capture()
    config = siphon_config(ctx, mode=mode, default="sip", transports=TRANSPORTS["ws"])
    ctx.start_siphon(config, env=call_env())
    harness.run_uas(ctx, "udp")
    t0 = time.time()
    log_path = ctx.path("wsua.json")
    proc = ctx._spawn("wsua", [sys.executable, "-I", os.path.join(rig.HERE, "wsua.py"), UAC_IP, str(ctx.uac_port),
                                SIPHON_IP, str(ctx.siphon_ws_port), f"sip:bob@{UAS_IP}:{ctx.uas_port};transport=udp", log_path])
    try:
        proc.wait(timeout=30)
    except subprocess.TimeoutExpired:
        ctx.kill_proc(proc)
    ctx.check("WS caller exit 0", proc.returncode == 0, f"rc={proc.returncode}; see wsua.log")
    harness.settle_spool(ctx, expect_final=2 if mode == "b2bua" else 1)
    ctx.stop_wire_capture()
    ws_port = ctx.siphon_ws_port
    per_file, wire = harness.verify_sip(ctx, expect_files=2 if mode == "b2bua" else 1, ws_ports=(ws_port,))
    check_folders(ctx, per_file, t0, time.time())
    ws_wire = [m for m in wire if ws_port in (m.sport, m.dport)]
    ctx.check("WS leg: wire carries WebSocket text frames with SIP (decoded from the capture)", len(ws_wire) >= 5, f"{len(ws_wire)} frames")
    spool_ws = [m for msgs in per_file.values() for m in msgs if ws_port in (m.sport, m.dport)]
    ctx.check("WS leg: spool WS messages equal wire frame payloads, same ports and direction",
              [m.key() for m in spool_ws] == [m.key() for m in ws_wire], f"spool {len(spool_ws)} vs wire {len(ws_wire)}")
    import json
    if os.path.exists(log_path):
        client = json.load(open(log_path))
        sent = [(e["dir"], e["text"].encode("latin-1")) for e in client]
        got = [("sent" if m.sport == ctx.uac_port else "received", m.raw) for m in spool_ws]
        ctx.check("WS leg: spool equals what the WS client itself sent and received", sent == got,
                  f"client {len(sent)} vs spool {len(got)}")
    else:
        ctx.check("WS client wrote its frame log", False, log_path)


@case("sip_b2bua_ws_default_sip")
def _(ctx):
    """B2BUA, caller leg over WebSocket (plain ws://, frames visible on the wire)."""
    ws_case(ctx, "b2bua")


@case("sip_proxy_ws_default_sip")
def _(ctx):
    """Proxy, caller leg over WebSocket."""
    ws_case(ctx, "proxy")


def wss_case(ctx, mode):
    ctx.start_wire_capture()
    config = siphon_config(ctx, mode=mode, default="sip", transports=("udp", "wss"))
    ctx.start_siphon(config, env=call_env())
    harness.run_uas(ctx, "udp")
    t0 = time.time()
    log_path = ctx.path("wsua.json")
    cert, _key = rig.ensure_tls_material(ctx.dir)
    proc = ctx._spawn("wsua", [sys.executable, "-I", os.path.join(rig.HERE, "wsua.py"), UAC_IP, str(ctx.uac_port),
                                SIPHON_IP, str(ctx.siphon_wss_port), f"sip:bob@{UAS_IP}:{ctx.uas_port};transport=udp", log_path],
                      env={"WSUA_TLS_CA": cert})
    try:
        proc.wait(timeout=30)
    except subprocess.TimeoutExpired:
        ctx.kill_proc(proc)
    ctx.check("WSS caller exit 0 (TLS handshake verified against the rig CA, WebSocket upgrade, call)", proc.returncode == 0,
              f"rc={proc.returncode}; see wsua.log")
    expect = 2 if mode == "b2bua" else 1
    harness.settle_spool(ctx, expect_final=expect)
    ctx.stop_wire_capture()
    wss_port = ctx.siphon_wss_port
    per_file, _wire = harness.verify_sip(ctx, expect_files=expect, tls_ports=(wss_port,), encrypted_ports=(wss_port,))
    check_folders(ctx, per_file, t0, time.time())
    # the WSS leg: the wire is ciphertext, so the reference is the client's own frame log
    spool = [m for msgs in per_file.values() for m in msgs if wss_port in (m.sport, m.dport)]
    if os.path.exists(log_path):
        client = json.load(open(log_path))
        sent = [(e["dir"], e["text"].encode("latin-1")) for e in client]
        got = [("sent" if m.sport == ctx.uac_port else "received", m.raw) for m in spool]
        ctx.check("WSS leg: spool holds exactly the SIP the client sent and received, in order, with direction",
                  bool(sent) and sent == got, f"client {len(sent)} vs spool {len(got)}; first diff: {_first_diff(sent, got)}")
    else:
        ctx.check("WSS client wrote its frame log", False, log_path)
    ctx.check("WSS leg: spool addresses are the real client and listener, written as TCP",
              bool(spool) and all({(m.src, m.dst)} <= {(UAC_IP, SIPHON_IP), (SIPHON_IP, UAC_IP)} for m in spool) and
              all(m.proto == "tcp" for m in spool), f"{len(spool)} messages")
    frames = [f for f in pcapio.read_frames(ctx.wire_path) if f.proto == "tcp" and wss_port in (f.sport, f.dport)]
    data = [f for f in frames if f.payload]
    ctx.check("WSS leg: the wire flow carries TLS records only (no HTTP upgrade, no WebSocket frame, no SIP in clear)",
              bool(data) and all(f.payload[0] in (0x14, 0x15, 0x16, 0x17) for f in data) and
              not any(token in f.payload for f in data for token in (b"INVITE", b"Upgrade", b"SIP/2.0")),
              f"{len(frames)} TCP frames on the WSS port")
    ctx.check("WSS leg: wire client port equals the client's bound port",
              bool(data) and {(f.sport, f.dport) for f in data} <= {(ctx.uac_port, wss_port), (wss_port, ctx.uac_port)},
              f"{sorted({(f.sport, f.dport) for f in data})}")
    if spool and data:
        lo, hi = min(f.ts for f in frames), max(f.ts for f in frames)
        ctx.check("WSS leg: spool timestamps lie inside the wire flow's lifetime (+-50 ms)",
                  all(lo - 0.05 <= m.ts <= hi + 0.05 for m in spool), f"flow {lo:.3f}..{hi:.3f}")


@case("sip_b2bua_wss_default_sip")
def _(ctx):
    """B2BUA, caller leg over secure WebSocket (wss://): plaintext SIP in the file, ciphertext on the wire."""
    wss_case(ctx, "b2bua")


@case("sip_proxy_wss_default_sip")
def _(ctx):
    """Proxy, caller leg over secure WebSocket (wss://)."""
    wss_case(ctx, "proxy")


@case("sip_b2bua_ipv6_udp")
def _(ctx):
    """B2BUA over UDP on ::1 (IP version in the synthetic headers)."""
    ctx.start_wire_capture()
    config = siphon_config(ctx, mode="b2bua", default="sip")
    config["listen"] = {"udp": [f"[::1]:{ctx.siphon_port}"]}
    config["advertised_address"] = "::1"
    ctx.start_siphon(config, env=call_env())
    ctx.sipp("uas", sipp_gen.uas_xml(), ["-t", "u1", "-i", "::1", "-p", ctx.uas_port + 0, "-m", 1, "-timeout", 40], background=True)
    uac = ctx.sipp("uac", sipp_gen.uac_xml(), ["-t", "u1", "-i", "::1", "-p", ctx.uac_port, "-rsa", f"[::1]:{ctx.siphon_port}",
                                               "-m", 1, "-timeout", 40, f"[::1]:{ctx.uas_port}"], timeout=50)
    ctx.check("SIPp UAC exit 0", uac.returncode == 0, f"rc={uac.returncode}")
    harness.settle_spool(ctx, expect_final=2)
    ctx.stop_wire_capture()
    per_file, wire = harness.verify_sip(ctx, expect_files=2)
    ctx.check("IPv6 addresses and ip version 6 in every spool frame",
              all(m.ipver == 6 and m.src == "::1" and m.dst == "::1" for msgs in per_file.values() for m in msgs), "")


@case("spool_modes_files_0600_dirs_0700")
def _(ctx):
    """Finished spool files are mode 0600, spool and day/hour directories 0700."""
    basic_sip_case(ctx, "b2bua", "sip")
    bad = []
    for current, dirs, files in os.walk(ctx.spool_dir):
        mode = os.stat(current).st_mode & 0o777
        if mode != 0o700:
            bad.append(f"dir {os.path.relpath(current, ctx.dir)} is {mode:04o}")
        for name in files:
            mode = os.stat(os.path.join(current, name)).st_mode & 0o777
            if mode != 0o600:
                bad.append(f"file {name} is {mode:04o}")
    ctx.check("every spool file is 0600 and every spool directory 0700", not bad, "; ".join(bad))


# ------------------------------------------------------------------ decision matrix

@case("decision_default_off_no_override_no_file")
def _(ctx):
    """default off + script says nothing: no file, and the tap stays silent."""
    ctx.start_wire_capture()
    ctx.start_siphon(siphon_config(ctx, mode="b2bua", default="off"), env=call_env())
    harness.run_uas(ctx)
    uac = harness.run_uac(ctx)
    ctx.check("SIPp UAC exit 0", uac.returncode == 0, f"rc={uac.returncode}")
    time.sleep(3)
    ctx.stop_wire_capture()
    files = harness.spool_files(ctx)
    wire = oracle_sip.wire_messages(pcapio.read_frames(ctx.wire_path))
    ctx.check("the call really happened on the wire", len(wire) >= 10, f"{len(wire)} wire messages")
    ctx.check("no spool file of any kind", not files, f"{sorted(files)}")


@case("decision_default_off_script_on_b2bua")
def _(ctx):
    """default off, call.capture() in the script: one file with the INVITE first."""
    # documented: with default off the capture opens when the script asks, so the 100 Trying siphon
    # already sent to the caller before the script ran is not in the file
    per_file, _wire = basic_sip_case(ctx, "b2bua", "off", capture="on",
                                     allow_missing=lambda m: m.kind == "100" and m.dst == UAC_IP)
    ctx.check("every file starts with its held INVITE", all(v[0].kind == "INVITE" for v in per_file.values()),
              str([v[0].start for v in per_file.values()]))


@case("decision_default_off_script_on_proxy")
def _(ctx):
    """default off, request.capture() in the script (proxy)."""
    per_file, _wire = basic_sip_case(ctx, "proxy", "off", capture="on")
    ctx.check("every file starts with its held INVITE", all(v[0].kind == "INVITE" for v in per_file.values()),
              str([v[0].start for v in per_file.values()]))


@case("decision_default_sip_script_off_b2bua")
def _(ctx):
    """default sip, call.capture(False): no file left."""
    ctx.start_wire_capture()
    ctx.start_siphon(siphon_config(ctx, mode="b2bua", default="sip"), env=call_env("off"))
    harness.run_uas(ctx)
    uac = harness.run_uac(ctx)
    ctx.check("SIPp UAC exit 0", uac.returncode == 0, f"rc={uac.returncode}")
    time.sleep(3)
    ctx.stop_wire_capture()
    files = harness.spool_files(ctx)
    ctx.check("call completed on the wire", len(oracle_sip.wire_messages(pcapio.read_frames(ctx.wire_path))) >= 10, "")
    ctx.check("no spool file (capture(False) removes the early capture)", not files, f"{sorted(files)}")


@case("decision_default_sip_script_off_proxy")
def _(ctx):
    """default sip, request.capture(False) (proxy): no file left."""
    ctx.start_wire_capture()
    ctx.start_siphon(siphon_config(ctx, mode="proxy", default="sip"), env=call_env("off"))
    harness.run_uas(ctx)
    uac = harness.run_uac(ctx)
    ctx.check("SIPp UAC exit 0", uac.returncode == 0, f"rc={uac.returncode}")
    time.sleep(3)
    ctx.stop_wire_capture()
    files = harness.spool_files(ctx)
    ctx.check("call completed on the wire", len(oracle_sip.wire_messages(pcapio.read_frames(ctx.wire_path))) >= 10, "")
    ctx.check("no spool file", not files, f"{sorted(files)}")


@case("failed_call_486_b2bua")
def _(ctx):
    """B2BUA call answered 486 by the callee: file holds the INVITE..ACK exchange of both legs."""
    basic_sip_case(ctx, "b2bua", "sip", uac_xml=sipp_gen.uac_xml(final=486), uas_xml=sipp_gen.uas_busy_xml())


@case("failed_call_486_proxy")
def _(ctx):
    """Proxy call answered 486: file closes when the INVITE fails."""
    basic_sip_case(ctx, "proxy", "sip", uac_xml=sipp_gen.uac_xml(final=486), uas_xml=sipp_gen.uas_busy_xml())


@case("inbound_limit_refused_leaves_no_file")
def _(ctx):
    """b2bua.inbound_limit refuses the 2nd INVITE: no file for it, the 1st call's file is whole."""
    ctx.start_wire_capture()
    config = siphon_config(ctx, mode="b2bua", default="sip", b2bua={"inbound_limit": {"max_concurrent_calls": 1}})
    ctx.start_siphon(config, env=call_env())
    harness.run_uas(ctx)
    first = ctx.sipp("uac", sipp_gen.uac_xml(hold_ms=5000), harness.sipp_common(ctx, "udp", UAC_IP, ctx.uac_port) +
                     ["-rsa", f"{SIPHON_IP}:{ctx.siphon_port}", "-m", 1, "-timeout", 40, f"{UAS_IP}:{ctx.uas_port}"], background=True)
    time.sleep(2.0)
    refused = ctx.sipp("uac_refused", sipp_gen.uac_xml(user="refused", final=503),
                       harness.sipp_common(ctx, "udp", UAC_IP, ctx.uac_port + 10) +
                       ["-rsa", f"{SIPHON_IP}:{ctx.siphon_port}", "-m", 1, "-timeout", 20, f"{UAS_IP}:{ctx.uas_port}"], timeout=30)
    ctx.check("refused call got the 503 SIPp expected", refused.returncode == 0, f"rc={refused.returncode}")
    first.wait(timeout=40)
    ctx.check("first call completed", first.returncode == 0, f"rc={first.returncode}")
    harness.settle_spool(ctx, expect_final=2)
    ctx.stop_wire_capture()
    wire_all = oracle_sip.wire_messages(pcapio.read_frames(ctx.wire_path))
    refused_ids = {m.call_id for m in wire_all if b"From: <sip:refused@" in m.raw}
    ctx.check("the refused INVITE is on the wire with a 503", any(m.kind == "503" and m.call_id in refused_ids for m in wire_all),
              f"call-ids {refused_ids}")
    per_file, wire = harness.verify_sip(ctx, expect_files=2, exclude=lambda m: m.call_id in refused_ids)
    spooled_ids = {m.call_id for msgs in per_file.values() for m in msgs}
    ctx.check("no refused Call-ID in any spool file", not (spooled_ids & refused_ids), f"{spooled_ids & refused_ids}")


@case("midcall_capture_start_stop_b2bua")
def _(ctx):
    """default off; call.capture_start() / capture_stop() from INFO mid-call: both legs' files cover the window only."""
    ctx.start_wire_capture()
    ctx.start_siphon(siphon_config(ctx, mode="b2bua", default="off"), env=call_env())
    harness.run_uas(ctx)
    xml = sipp_gen.uac_xml(infos=[(600, "capture_start"), (1500, "capture_stop")], hold_ms=5000)
    uac = harness.run_uac(ctx, xml=xml)
    ctx.check("SIPp UAC exit 0", uac.returncode == 0, f"rc={uac.returncode}")
    harness.settle_spool(ctx, expect_final=2)
    ctx.stop_wire_capture()
    per_file, wire = harness.verify_sip(ctx, expect_files=2, enforce_all_wire=False, sidecars=False, allow_empty=True)
    messages = [m for msgs in per_file.values() for m in msgs]
    kinds = {os.path.basename(r)[:8]: [m.kind for m in msgs] for r, msgs in per_file.items()}
    ctx.note(f"messages per leg file: {kinds}")
    allkinds = [m.kind for m in messages]
    ctx.check("nothing from before capture_start (no INVITE, no 180)", "INVITE" not in allkinds and "180" not in allkinds, f"{kinds}")
    ctx.check("capture_stop: the final BYE is not in any file (stops at once)", "BYE" not in allkinds, f"{kinds}")
    ctx.check("the A-leg file holds the INFO exchange", any(m.kind == "INFO" for m in messages), f"{kinds}")
    if messages:
        lo, hi = min(m.ts for m in messages), max(m.ts for m in messages)
        failures, stats = oracle_sip.compare("midcall", messages, wire, window=(lo, hi), window_tolerance=0.0,
                                             groups=list(per_file.values()))
        ctx.check("every message is on the wire (identical) and none inside the captured window is missing",
                  not failures, "\n".join(failures[:10]))
    harness.check_sidecars(ctx, "midcall", per_file, allow_empty=True)


def fork_case(ctx, strategy, uas1_xml, uas2_xml, expect_legs, loser_early):
    ctx.start_wire_capture()
    uas2_port = ctx.sip_base + 6
    uri2 = f"sip:bob@{UAS_IP}:{uas2_port};transport=udp"
    ctx.start_siphon(siphon_config(ctx, mode="b2bua", default="sip"),
                     env=dict(call_env(), PCAP_E2E_FORK=strategy, PCAP_E2E_UAS2=uri2))
    ctx.sipp("uas", uas1_xml, harness.sipp_common(ctx, "udp", UAS_IP, ctx.uas_port) + ["-m", 1, "-timeout", 40], background=True)
    ctx.sipp("uas2", uas2_xml, harness.sipp_common(ctx, "udp", UAS_IP, uas2_port) + ["-m", 1, "-timeout", 40], background=True)
    uac = harness.run_uac(ctx, xml=sipp_gen.uac_xml(hold_ms=1500))
    ctx.check("SIPp UAC exit 0", uac.returncode == 0, f"rc={uac.returncode}")
    harness.settle_spool(ctx, expect_final=len(expect_legs))
    ctx.stop_wire_capture()
    per_file, wire = harness.verify_sip(ctx, expect_files=len(expect_legs), expect_legs=expect_legs)
    import json
    docs = {}
    for relative in per_file:
        doc = json.load(open(os.path.join(ctx.spool_dir, relative[:-5] + ".json")))
        docs[doc["leg"]] = (relative, doc)
    if loser_early and "a" in docs:
        ended_a = harness.parse_rfc3339(docs["a"][1]["ended"])
        for leg in ("b", "b2"):
            if leg in docs:
                kinds = [m.kind for m in per_file[docs[leg][0]]]
                if "CANCEL" in kinds or "503" in kinds:
                    early = harness.parse_rfc3339(docs[leg][1]["ended"]) < ended_a - 0.8
                    ctx.check(f"losing leg {leg} closed early (before the call's end), file holds {kinds}", early,
                              f"leg {leg} ended {docs[leg][1]['ended']}, A-leg ended {docs['a'][1]['ended']}")
    return per_file


@case("fork_parallel_loser_gets_own_file")
def _(ctx):
    """B2BUA parallel fork: winner + losing branch (CANCELled) each get a file, loser closed early."""
    fork_case(ctx, "parallel", sipp_gen.uas_cancelled_xml(), sipp_gen.uas_xml(answer_delay_ms=200), ["a", "b", "b2"], True)


@case("fork_sequential_failover")
def _(ctx):
    """B2BUA sequential failover: first callee answers 503, second answers; the failed attempt has its own early-closed file."""
    fork_case(ctx, "sequential", sipp_gen.uas_busy_xml(503, "Service Unavailable"), sipp_gen.uas_xml(answer_delay_ms=200), ["a", "b", "b2"], True)


@case("transfer_refer_new_leg_file")
def _(ctx):
    """REFER transfer: the new leg gets its own file."""
    ctx.skip("not driven: the rig's UAs do not implement REFER/NOTIFY handling; leg-per-transfer is covered by siphon's unit tests")


@case("one_file_per_call_b2bua_5_calls")
def _(ctx):
    """5 B2BUA calls: exactly 10 finished files (one per leg), no .part, all folders right."""
    basic_sip_case(ctx, "b2bua", "sip", calls=5)


@case("one_file_per_call_proxy_5_calls")
def _(ctx):
    """5 proxied calls: exactly 5 finished files, no .part."""
    basic_sip_case(ctx, "proxy", "sip", calls=5)


# ------------------------------------------------------------------ retention

def make_filler_pcap(path, size_bytes, mtime):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    packets = [(1.0, b"\x00" * 1000)] * max(1, size_bytes // 1016)
    pcapio.write_pcap(path, packets)
    os.utime(path, (mtime, mtime))


def _retention_age(ctx):
    day = 86400
    now = time.time()
    names = {"old-a": 3 * day, "old-b": 2 * day + 3600, "young": 600}
    paths = {}
    for name, age in names.items():
        stamp = now - age
        folder = time.strftime("%Y-%m-%d/%H", time.gmtime(stamp))
        paths[name] = os.path.join(folder, f"{name}.pcap")
        make_filler_pcap(os.path.join(ctx.spool_dir, paths[name]), 4000, stamp)
    return paths


def _retention_size(ctx):
    now = time.time()
    paths = {}
    for number, name in enumerate(("s1-oldest", "s2", "s3", "s4-newest")):
        stamp = now - 4000 + 600 * number
        folder = time.strftime("%Y-%m-%d/%H", time.gmtime(stamp))
        paths[name] = os.path.join(folder, f"{name}.pcap")
        make_filler_pcap(os.path.join(ctx.spool_dir, paths[name]), 400 * 1024, stamp)
    return paths


def run_retention(ctx, kind):
    os.makedirs(ctx.spool_dir, exist_ok=True)
    if kind == "age":
        paths = _retention_age(ctx)
        retention = {"max_age_hours": 24, "max_total_size_mb": 0, "sweep_interval_secs": 1}
        gone, kept = [paths["old-a"], paths["old-b"]], [paths["young"]]
    else:
        paths = _retention_size(ctx)
        # 4 x 400 KiB = 1.6 MiB; bound 1 MiB -> the two oldest go, the live call's .part is never counted out
        retention = {"max_age_hours": 0, "max_total_size_mb": 1, "sweep_interval_secs": 1}
        gone, kept = [paths["s1-oldest"], paths["s2"]], [paths["s3"], paths["s4-newest"]]
    ctx.start_wire_capture()
    ctx.start_siphon(siphon_config(ctx, mode="b2bua", default="sip", pcap={"retention": retention}), env=call_env())
    harness.run_uas(ctx)
    long_call = ctx.sipp("uac", sipp_gen.uac_xml(hold_ms=15000), harness.sipp_common(ctx, "udp", UAC_IP, ctx.uac_port) +
                         ["-rsa", f"{SIPHON_IP}:{ctx.siphon_port}", "-m", 1, "-timeout", 40, f"{UAS_IP}:{ctx.uas_port}"], background=True)
    time.sleep(4.5)
    # a short-lived capture is held in memory: no file of the live call exists yet (only the filler files)
    early = [p for p in harness.spool_files(ctx) if p.endswith(".part")]
    ctx.check("a call under 10 s is held in memory: no .part exists for it yet", not early, f"{early}")
    time.sleep(8.0)
    files = harness.spool_files(ctx)
    live = [p for p in files if p.endswith(".part")]
    ctx.check("past 10 s the capture is spilled: a live .part per leg exists while the sweeps run", len(live) == 2, f"{live}")
    ctx.check(f"{kind}: files over the bound were removed", not [p for p in gone if p in files],
              f"still present: {[p for p in gone if p in files]}")
    ctx.check(f"{kind}: files inside the bound were kept", all(p in files for p in kept),
              f"missing: {[p for p in kept if p not in files]}")
    ctx.check(f"{kind}: the live .part was not deleted and is growing or whole", all(p in files for p in live), "")
    long_call.wait(timeout=40)
    final = harness.settle_spool(ctx, expect_final=len(kept) + 2)
    new = [p for p in harness.finals(final) if p not in kept]
    ctx.check(f"{kind}: the live call finished as exactly one .pcap per leg", len(new) == 2, f"{new}")
    ctx.stop_wire_capture()
    harness.verify_sip(ctx, label=f"{kind}-live-call", known=tuple(paths.values()))
    # what the sweeper does to emptied day/hour folders is reported, not judged
    empty = [os.path.join(c) for c, d, f in os.walk(ctx.spool_dir) if not d and not f]
    ctx.note(f"empty folders left after retention: {len(empty)}")


@case("retention_by_age")
def _(ctx):
    """max_age_hours: old finished files go, young ones and the live .part stay."""
    run_retention(ctx, "age")


@case("retention_by_size")
def _(ctx):
    """max_total_size_mb: oldest finished files go first, live .part stays."""
    run_retention(ctx, "size")


import media_cases  # noqa: E402

REGISTRY.extend(media_cases.MEDIA_CASES)
