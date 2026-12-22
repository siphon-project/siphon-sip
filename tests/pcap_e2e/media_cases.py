"""Media cases: siphon + siphon-rtp (userspace datapath) + SIPp pcap_play, wire capture as oracle."""
import os
import time

import json
import subprocess
import sys

import gen_media
import harness
import oracle_diameter
import oracle_media
import oracle_sip
import pcapio
import rig
import sipp_gen
import srtp
from harness import call_env, siphon_config
from rig import SIPHON_IP, UAC_IP, UAS_IP

MEDIA_CASES = []

SIPP_MEDIA_PORT = 6000


def mcase(name):
    def register(fn):
        MEDIA_CASES.append((name, fn, (fn.__doc__ or "").strip().splitlines()[0] if fn.__doc__ else ""))
        return fn
    return register



UAC_AUDIO_PORT, UAS_AUDIO_PORT = 6000, 6000
UAC_TEXT_PORT, UAS_TEXT_PORT = 6004, 6004

AUDIO_SEND_UAC = {"ssrc": 0x1000AAAA, "seq0": 1000, "count": 60, "variants": True, "dtmf": True, "rtcp": "none"}
AUDIO_SEND_UAS = {"ssrc": 0x2000BBBB, "seq0": 5000, "count": 60, "variants": True, "dtmf": True, "rtcp": "none", "ts_tag": 7}
TEXT_WORDS = ["H", "e", "llo ", "wo", "rld ", "\u00e9t\u00e9", " ok", "!", "\r\n"]
TEXT_SEND_UAC = {"ssrc": 0x3000CCCC, "seq0": 300, "interval_ms": 100, "text": TEXT_WORDS}


def port_range(ctx):
    return (ctx.media_base, ctx.media_base + 99)


def streams_spec(role, rtcp="none", text=False, audio=True, audio_send=True):
    base_audio = AUDIO_SEND_UAC if role == "uac" else AUDIO_SEND_UAS
    streams = {}
    if audio:
        send = dict(base_audio, rtcp=rtcp) if audio_send else None
        streams["audio"] = {"port": UAC_AUDIO_PORT if role == "uac" else UAS_AUDIO_PORT, "mux": rtcp == "mux", "send": send}
    if text:
        streams["text"] = {"port": UAC_TEXT_PORT if role == "uac" else UAS_TEXT_PORT, "mux": False,
                           "send": TEXT_SEND_UAC if role == "uac" else None}
    return streams


def run_pyua_call(ctx, mode="b2bua", default="sip_and_media", capture="", pcap_cfg=None, engine_extra="default",
                  rtcp="none", text=False, audio=True, hold_s=1.0, engine=True, media_cfg=None, use_media=True,
                  uac_streams=None, uas_streams=None, config_hook=None, infos=None, env_extra=None,
                  after_siphon=None):
    ctx.start_wire_capture()
    if engine:
        extra = {"pcap_spool_dir": ctx.engine_spool_dir} if engine_extra == "default" else dict(engine_extra)
        ctx.start_engine(extra)
    config = siphon_config(ctx, mode=mode, default=default, media=media_cfg if media_cfg is not None else {}, pcap=pcap_cfg)
    if config_hook:
        config_hook(config)
    siphon = ctx.start_siphon(config, env=dict(call_env(capture, media=use_media), **(env_extra or {})))
    if after_siphon:
        after_siphon()
    target = f"sip:bob@{UAS_IP}:{ctx.uas_port};transport=udp"
    uas_spec = {"role": "uas", "local_ip": UAS_IP, "sip_port": ctx.uas_port, "siphon": [SIPHON_IP, ctx.siphon_port],
                "log": ctx.path("uas.json"), "streams": uas_streams or streams_spec("uas", rtcp, text, audio)}
    uac_spec = {"role": "uac", "local_ip": UAC_IP, "sip_port": ctx.uac_port, "siphon": [SIPHON_IP, ctx.siphon_port],
                "target_uri": target, "log": ctx.path("uac.json"), "hold_s": hold_s, "infos": infos or [],
                "streams": uac_streams or streams_spec("uac", rtcp, text, audio)}
    procs = {}
    for name, spec in (("uas", uas_spec), ("uac", uac_spec)):
        path = ctx.write(f"{name}_spec.json", json.dumps(spec))
        procs[name] = ctx._spawn(f"pyua_{name}", [sys.executable, "-I", os.path.join(rig.HERE, "pyua.py"), path])
        if name == "uas":
            time.sleep(0.4)
    t0 = time.time()
    for name, proc in procs.items():
        try:
            proc.wait(timeout=60)
        except subprocess.TimeoutExpired:
            ctx.kill_proc(proc)
    ctx.check("UAC and UAS ran to completion", all(p.returncode == 0 for p in procs.values()),
              {n: p.returncode for n, p in procs.items()} and str({n: p.returncode for n, p in procs.items()}))
    return {"t0": t0, "siphon": siphon, "uac_log": ctx.path("uac.json"), "uas_log": ctx.path("uas.json")}


def finish(ctx, info, expect_final=1, settle=15):
    harness.settle_spool(ctx, expect_final=expect_final, timeout=settle)
    time.sleep(0.5)
    ctx.stop_wire_capture()
    info["files"] = harness.spool_files(ctx)
    info["engine_files"] = rig.list_spool(ctx.engine_spool_dir) if os.path.isdir(ctx.engine_spool_dir) else {}
    info["t1"] = time.time()
    try:
        info["metrics"] = ctx.metrics()
        ctx.note("siphon_pcap_spool_media_total: " + str({k.split("outcome=")[1].strip('"}'): v for k, v in info["metrics"].items()
                                                         if k.startswith("siphon_pcap_spool_media_total")}))
    except Exception as error:  # noqa: BLE001
        info["metrics"] = {}
        ctx.note(f"siphon metrics unavailable: {error!r}")
    return info


def sender_ground_truth(ctx, info, wire_frames):
    """The UAs logged every datagram they sent: the wire capture must hold all of them (oracle completeness)."""
    rng = port_range(ctx)
    ingress = oracle_media.wire_ingress(wire_frames, rng)
    sent = 0
    for log in (info["uac_log"], info["uas_log"]):
        if os.path.exists(log):
            sent += len(json.load(open(log))["sent"])
    ctx.check("wire capture is complete: every datagram the UAs logged as sent reached the engine's ports on the wire",
              sent == len(ingress), f"UAs sent {sent}, wire shows {len(ingress)} to the engine")
    return sent


def nfiles(mode):
    return 2 if mode == "b2bua" else 1


def leg_files(ctx, info):
    """[(relative path, sidecar dict)] for every final pcap."""
    out = []
    for relative in harness.finals(info["files"]):
        sidecar = os.path.join(ctx.spool_dir, relative[:-5] + ".json")
        try:
            out.append((relative, json.load(open(sidecar))))
        except (OSError, ValueError):
            out.append((relative, {}))
    return out


def party_of(doc, mode):
    if mode != "b2bua":
        return None
    return UAC_IP if doc.get("leg") == "a" else UAS_IP


def verify_media_file(ctx, info, policy, label="media", mode="b2bua", merged=True, expect_sip=True, expect_media="merged"):
    """One pcap per leg (b2bua) or one for the call (proxy): SIP + that side's media, ingress and egress, vs the wire."""
    wire_frames = pcapio.read_frames(ctx.wire_path)
    sender_ground_truth(ctx, info, wire_frames)
    files = leg_files(ctx, info)
    ctx.check(f"{label}: {nfiles(mode)} final .pcap(s) for the call", len(files) == nfiles(mode), f"{[f for f, _ in files]}")
    results = []
    for relative, doc in files:
        path = os.path.join(ctx.spool_dir, relative)
        tag = f"{label}[{doc.get('leg')}]"
        failures, stats = oracle_media.compare(path, wire_frames, port_range(ctx), policy, party_ip=party_of(doc, mode))
        ctx.check(f"{tag}: every RTP/RTCP packet of this leg (party ingress and engine egress) is in the file and matches the wire "
                  f"(5-tuple, SSRC, seq, ts, PT, lengths, bytes per policy, UDP checksum); none missing, none of the other leg",
                  not failures, "\n".join(failures[:15]))
        if failures and mode == "b2bua":
            relaxed_failures, relaxed_stats = oracle_media.compare(path, wire_frames, port_range(ctx), policy, party_ip=None)
            ctx.check(f"{tag}: diagnostic: the file's content is wire-correct if BOTH parties' media is expected in it "
                      f"(isolates the per-leg split from packet correctness)", not relaxed_failures,
                      "\n".join(relaxed_failures[:8]))
            ctx.note(f"{tag}: relaxed (both parties) {relaxed_stats}")
        ctx.check(f"{tag}: the file holds engine egress packets as well as ingress",
                  stats["of_which_engine_egress"] > 0 and stats["of_which_engine_egress"] < stats["matched"], f"{stats}")
        ctx.note(f"{tag}: {stats}")
        results.append((path, stats))
    if merged:
        left = [p for p in info["engine_files"] if ".media.pcap" in p]
        ctx.check(f"{label}: engine's media parts were removed after the merge", not left, f"{left}")
    if expect_sip:
        harness.verify_sip(ctx, label=f"{label}-sip", expect_files=nfiles(mode), media_range=port_range(ctx),
                           expect_media=expect_media)
    return results


POLICY_DEFAULT = {"audio": "header_only", "dtmf": "full", "text": "full"}
FULL_POLICY = {"audio": "full", "dtmf": "full", "text": "full"}


def non_vacuous(ctx, path, policy, label, expect_variants=True):
    frames = [f for f in pcapio.read_frames(path) if oracle_media.is_media_frame(f, port_range(ctx))]
    audio = [f for f in frames if oracle_media.classify(f.payload)[0] == "audio"]
    dtmf = [f for f in frames if oracle_media.classify(f.payload)[0] == "dtmf"]
    truncated = [f for f in audio if f.incl_len < f.orig_len]
    ctx.check(f"{label}: file holds audio and DTMF packets (check is not vacuous)", bool(audio) and bool(dtmf),
              f"{len(audio)} audio, {len(dtmf)} dtmf")
    if policy["audio"] == "header_only":
        ctx.check(f"{label}: every audio packet is truncated, every DTMF packet whole",
                  len(truncated) == len(audio) and all(f.incl_len == f.orig_len for f in dtmf),
                  f"{len(truncated)}/{len(audio)} audio truncated")
    else:
        ctx.check(f"{label}: no audio packet is truncated under audio=full", not truncated, f"{len(truncated)} truncated")
    if expect_variants:
        variants = [f for f in audio if (oracle_media.classify(f.payload)[1].csrc_count or oracle_media.classify(f.payload)[1].extension)]
        ctx.check(f"{label}: CSRC / header-extension packets present and handled", len(variants) >= 10, f"{len(variants)}")


def media_case(ctx, policy=POLICY_DEFAULT, variants=True, mode="b2bua", **kwargs):
    info = run_pyua_call(ctx, mode=mode, **kwargs)
    finish(ctx, info, expect_final=nfiles(mode))
    results = verify_media_file(ctx, info, policy, mode=mode)
    for path, _stats in results:
        non_vacuous(ctx, path, policy, f"media[{os.path.basename(path)[:12]}]", expect_variants=variants)
    return info


def metric_value(info, outcome):
    return rig.metric(info.get("metrics", {}), "siphon_pcap_spool_media_total", outcome=outcome)


def media_frames_in(ctx, path):
    return [f for f in pcapio.read_frames(path) if oracle_media.is_media_frame(f, port_range(ctx))]


for _mode in ("b2bua", "proxy"):
    def _make(mode):
        @mcase(f"media_{mode}_default_sip_and_media_header_only")
        def _(ctx):
            """default sip_and_media: audio header_only, DTMF full, CSRC/ext variants; per-leg files merged, ingress + egress."""
            media_case(ctx, mode=mode)

        @mcase(f"media_{mode}_script_media_true_default_sip")
        def _(ctx):
            """default sip, capture(media=True) before the offer in the same handler."""
            media_case(ctx, mode=mode, default="sip", capture="media")

        @mcase(f"media_{mode}_capture_true_follows_default_media")
        def _(ctx):
            """default sip_and_media: capture() with no media argument captures media too."""
            media_case(ctx, mode=mode, capture="on")

        @mcase(f"media_{mode}_capture_media_false_forces_sip_only")
        def _(ctx):
            """default sip_and_media: capture(media=False) -> SIP-only file(s), sidecar media=sip_only, no engine file."""
            info = run_pyua_call(ctx, mode=mode, capture="nomedia")
            finish(ctx, info, expect_final=nfiles(mode))
            files = leg_files(ctx, info)
            ctx.check(f"{nfiles(mode)} SIP-only final file(s)", len(files) == nfiles(mode), f"{[f for f, _ in files]}")
            ctx.check("engine wrote no media file", not info["engine_files"], f"{info['engine_files']}")
            for relative, _doc in files:
                ctx.check(f"{os.path.basename(relative)} holds no RTP/RTCP",
                          not media_frames_in(ctx, os.path.join(ctx.spool_dir, relative)), "")
            harness.verify_sip(ctx, label="sip-only", expect_files=nfiles(mode), media_range=port_range(ctx), expect_media="sip_only")
    _make(_mode)


@mcase("media_b2bua_audio_full_from_config")
def _(ctx):
    """media_payload.audio=full in config, engine pcap_audio_max=full: payload bytes identical, both hops."""
    media_case(ctx, pcap_cfg={"media_payload": {"audio": "full", "dtmf": "full", "text": "full"}},
               engine_extra={"pcap_spool_dir": ctx.engine_spool_dir, "pcap_audio_max": "full"}, policy=FULL_POLICY)


@mcase("media_proxy_audio_full_from_script_payload")
def _(ctx):
    """request.capture(media=True, payload={audio: full}) with engine pcap_audio_max=full."""
    media_case(ctx, mode="proxy", default="off", capture="full", policy=FULL_POLICY,
               engine_extra={"pcap_spool_dir": ctx.engine_spool_dir, "pcap_audio_max": "full"})


def refused_checks(ctx, info, mode):
    files = leg_files(ctx, info)
    ctx.check(f"{nfiles(mode)} final SIP file(s), the call was not failed", len(files) == nfiles(mode), f"{[f for f, _ in files]}")
    media_in_files = sum(len(media_frames_in(ctx, os.path.join(ctx.spool_dir, r))) for r, _ in files)
    ctx.check("no media in the SIP files and none left in the engine spool", not media_in_files and not info["engine_files"],
              f"{media_in_files} media frames; engine files {info['engine_files']}")
    ctx.check(f"engine_refused counted once per capture offer ({nfiles(mode)}: one per leg file)", metric_value(info, "engine_refused") == nfiles(mode),
              f"{ {k: v for k, v in info['metrics'].items() if 'pcap_spool_media' in k} }")
    ctx.check("the media itself still flowed (the call was not failed by its capture)",
              len(oracle_media.wire_ingress(pcapio.read_frames(ctx.wire_path), port_range(ctx))) > 50, "")
    harness.verify_sip(ctx, label="refused-sip", expect_files=nfiles(mode), media_range=port_range(ctx), expect_media="engine_refused")


@mcase("media_b2bua_audio_full_refused_by_engine_ceiling")
def _(ctx):
    """audio=full (config) vs engine pcap_audio_max=header_only: call succeeds, SIP-only, engine_refused once."""
    info = run_pyua_call(ctx, pcap_cfg={"media_payload": {"audio": "full", "dtmf": "full", "text": "full"}})
    finish(ctx, info, expect_final=2)
    refused_checks(ctx, info, "b2bua")


@mcase("media_proxy_audio_full_script_refused_by_engine_ceiling")
def _(ctx):
    """request.capture(payload audio full) vs engine header_only: SIP-only, engine_refused."""
    info = run_pyua_call(ctx, mode="proxy", default="off", capture="full")
    finish(ctx, info, expect_final=1)
    refused_checks(ctx, info, "proxy")


@mcase("media_b2bua_engine_without_spool_dir")
def _(ctx):
    """engine with no pcap_spool_dir (default sip_and_media): offer sent without the capture, SIP-only, engine_refused."""
    info = run_pyua_call(ctx, engine_extra={})
    finish(ctx, info, expect_final=2)
    refused_checks(ctx, info, "b2bua")


@mcase("media_b2bua_script_off_default_media_leaves_nothing")
def _(ctx):
    """default sip_and_media, call.capture(False): no SIP file and no engine file."""
    info = run_pyua_call(ctx, capture="off")
    time.sleep(3)
    finish(ctx, info, expect_final=0, settle=1)
    ctx.check("no siphon spool file", not info["files"], f"{sorted(info['files'])}")
    ctx.check("no engine media file", not info["engine_files"], f"{sorted(info['engine_files'])}")


for _mode in ("b2bua", "proxy"):
    def _make_decline(mode):
        @mcase(f"media_{mode}_decline_after_offer_discards_engine_file")
        def _(ctx):
            """capture(media=True), offer, capture(False): engine file deleted (discarded), no SIP files."""
            info = run_pyua_call(ctx, mode=mode, capture="decline", default="off")
            time.sleep(3)
            finish(ctx, info, expect_final=0, settle=1)
            ctx.check("no siphon spool file", not info["files"], f"{sorted(info['files'])}")
            ctx.check("engine media files deleted", not info["engine_files"], f"{sorted(info['engine_files'])}")
            ctx.check("outcome discarded counted", metric_value(info, "discarded") >= 1,
                      f"discarded={metric_value(info, 'discarded')} unmatched={metric_value(info, 'unmatched')}")
    _make_decline(_mode)


@mcase("media_b2bua_rtcp_mux")
def _(ctx):
    """a=rtcp-mux: RTCP on the RTP port, whole in each leg's file (ingress and egress)."""
    media_case(ctx, rtcp="mux")
    wire = pcapio.read_frames(ctx.wire_path)
    rtcp = [f for f in wire if oracle_media.is_media_frame(f, port_range(ctx)) and pcapio.is_rtcp(f.payload)]
    ctx.check("RTCP packets were really on the wire (non-vacuous)", len(rtcp) >= 4, f"{len(rtcp)}")


@mcase("media_b2bua_rtcp_separate_port")
def _(ctx):
    """RTCP on its own port (RTP+1): whole in each leg's file."""
    media_case(ctx, rtcp="separate")
    wire = pcapio.read_frames(ctx.wire_path)
    rtcp = [f for f in wire if oracle_media.is_media_frame(f, port_range(ctx)) and pcapio.is_rtcp(f.payload)]
    ctx.check("RTCP packets were really on the wire (non-vacuous)", len(rtcp) >= 4, f"{len(rtcp)}")


@mcase("media_b2bua_text_t140_with_audio_header_only")
def _(ctx):
    """T.140 text (RFC 4103) full and identical while audio is header_only."""
    info = run_pyua_call(ctx, text=True)
    finish(ctx, info, expect_final=2)
    results = verify_media_file(ctx, info, POLICY_DEFAULT)
    wire = pcapio.read_frames(ctx.wire_path)
    text = [f for f in oracle_media.wire_ingress(wire, port_range(ctx)) if oracle_media.classify(f.payload)[0] == "text"]
    ctx.check("T.140 packets reached the engine (non-vacuous)", len(text) >= 5, f"{len(text)}")
    got = [f for path, _ in results for f in media_frames_in(ctx, path) if oracle_media.classify(f.payload)[0] == "text"]
    ctx.check("T.140 packets are in the files whole", bool(got) and all(f.incl_len == f.orig_len for f in got), f"{len(got)} frames")


@mcase("media_b2bua_merge_false_leaves_files_per_leg")
def _(ctx):
    """merge=false: per leg a SIP pcap + sidecar (left_separate, media_file) and an engine media file; same name stems."""
    info = run_pyua_call(ctx, pcap_cfg={"merge": False})
    finish(ctx, info, expect_final=2)
    files = leg_files(ctx, info)
    media_files = sorted(p for p in info["engine_files"] if p.endswith(".media.pcap"))
    ctx.check("two SIP finals and two engine media finals", len(files) == 2 and len(media_files) == 2,
              f"{[f for f, _ in files]} / {info['engine_files']}")
    ctx.check("no .part in either spool", not [p for p in list(info["files"]) + list(info["engine_files"]) if ".part" in p], "")
    wire = pcapio.read_frames(ctx.wire_path)
    for relative, doc in files:
        stem = os.path.basename(relative)[:-len(".pcap")]
        mine = [m for m in media_files if os.path.basename(m).startswith(stem + ".")]
        ctx.check(f"leg {doc.get('leg')}: engine media file shares the name stem", len(mine) == 1, f"{media_files}")
        ctx.check(f"leg {doc.get('leg')}: sidecar media is left_separate and names the media file",
                  doc.get("media") == "left_separate" and bool(doc.get("media_file")), f"{doc.get('media')} {doc.get('media_file')}")
        ctx.check(f"leg {doc.get('leg')}: SIP file holds no media", not media_frames_in(ctx, os.path.join(ctx.spool_dir, relative)), "")
        if mine:
            failures, stats = oracle_media.compare(os.path.join(ctx.engine_spool_dir, mine[0]), wire, port_range(ctx),
                                                   POLICY_DEFAULT, party_ip=party_of(doc, "b2bua"))
            ctx.check(f"leg {doc.get('leg')}: engine media file matches the wire (both hops)", not failures, "\n".join(failures[:8]))
            ctx.note(f"leg {doc.get('leg')}: {stats}")
    harness.verify_sip(ctx, label="sip-part", expect_files=2, media_range=port_range(ctx), expect_media="left_separate")


@mcase("media_b2bua_split_spool_unreadable")
def _(ctx):
    """engine file unreadable from siphon's host: needs another uid; not possible on this rig."""
    ctx.skip("same-uid rig cannot make the engine's file unreadable for siphon; merge=false covers the 'both files left' outcome")


@mcase("media_b2bua_engine_killed_midcall_publishes_sip_only")
def _(ctx):
    """engine SIGKILLed mid-call: each leg's SIP file published alone after media_wait_secs (sidecar media=missing)."""
    ctx.start_wire_capture()
    ctx.start_engine({"pcap_spool_dir": ctx.engine_spool_dir})
    engine = [p for label, p in ctx.procs if label == "engine"][0]
    config = siphon_config(ctx, mode="b2bua", default="sip_and_media", media={}, pcap={"media_wait_secs": 3})
    ctx.start_siphon(config, env=call_env("", media=True))
    spec_uas = {"role": "uas", "local_ip": UAS_IP, "sip_port": ctx.uas_port, "siphon": [SIPHON_IP, ctx.siphon_port],
                "log": ctx.path("uas.json"), "streams": streams_spec("uas")}
    spec_uac = {"role": "uac", "local_ip": UAC_IP, "sip_port": ctx.uac_port, "siphon": [SIPHON_IP, ctx.siphon_port],
                "target_uri": f"sip:bob@{UAS_IP}:{ctx.uas_port};transport=udp", "log": ctx.path("uac.json"), "hold_s": 2.5,
                "streams": streams_spec("uac")}
    procs = []
    for name, spec in (("uas", spec_uas), ("uac", spec_uac)):
        path = ctx.write(f"{name}_spec.json", json.dumps(spec))
        procs.append(ctx._spawn(f"pyua_{name}", [sys.executable, "-I", os.path.join(rig.HERE, "pyua.py"), path]))
        time.sleep(0.4)
    time.sleep(2.0)
    ctx.kill_proc(engine)
    for proc in procs:
        proc.wait(timeout=60)
    call_ended = time.time()
    published = harness.wait_for(lambda: len(harness.finals(harness.spool_files(ctx))) >= 2, 14)
    delay = time.time() - call_ended
    info = finish(ctx, {"uac_log": ctx.path("uac.json"), "uas_log": ctx.path("uas.json")}, expect_final=2, settle=2)
    ctx.check("both legs' SIP files published without the engine's report", published, f"{harness.spool_files(ctx)}")
    ctx.check("outcome missing counted", metric_value(info, "missing") >= 1,
              f"{ {k: v for k, v in info['metrics'].items() if 'pcap_spool_media' in k} }")
    ctx.note(f"SIP files published {delay:.1f}s after the UAs finished; media_wait_secs=3, close grace 2s")
    ctx.check("published within media_wait_secs + close grace + margin of the call's end", delay <= 8, f"{delay:.1f}s")
    harness.verify_sip(ctx, label="killed-sip", expect_files=2, media_range=port_range(ctx), expect_media="missing")


@mcase("media_b2bua_midcall_capture_start_stop")
def _(ctx):
    """capture_start(media=True) then capture_stop() from INFO: each leg's file covers the window only, stop is immediate."""
    big = {"ssrc": 0x1000AAAA, "seq0": 1000, "count": 200, "variants": False, "dtmf": False, "rtcp": "none"}
    uac_streams = {"audio": {"port": UAC_AUDIO_PORT, "mux": False, "send": big}}
    uas_streams = {"audio": {"port": UAS_AUDIO_PORT, "mux": False, "send": dict(big, ssrc=0x2000BBBB, seq0=5000)}}
    info = run_pyua_call(ctx, default="off", uac_streams=uac_streams, uas_streams=uas_streams, hold_s=0.5,
                         infos=[[1.0, "capture_start_media"], [2.5, "capture_stop"]])
    finish(ctx, info, expect_final=2)
    files = leg_files(ctx, info)
    ctx.check("one file per leg", len(files) == 2, f"{[f for f, _ in files]}")
    wire = pcapio.read_frames(ctx.wire_path)
    uac_log = json.load(open(info["uac_log"]))
    infos = [e["ts"] for e in uac_log["sip"] if e["dir"] == "sent" and e["text"].startswith("INFO")]
    ctx.check("UAC sent both INFOs", len(infos) == 2, f"{infos}")
    t_start, t_stop = (infos + [0, 0])[:2]
    all_ingress = oracle_media.wire_ingress(wire, port_range(ctx))
    for relative, doc in files:
        path = os.path.join(ctx.spool_dir, relative)
        spool = media_frames_in(ctx, path)
        tag = f"leg {doc.get('leg')}"
        ctx.check(f"{tag}: holds some media but not the whole call", 0 < len(spool) < len(all_ingress), f"{len(spool)}")
        if not spool:
            continue
        lo, hi = min(f.ts for f in spool), max(f.ts for f in spool)
        ctx.check(f"{tag}: media starts at capture_start and stops at once at capture_stop",
                  t_start - 0.05 <= lo <= t_start + 0.6 and t_stop - 0.3 <= hi <= t_stop + 0.1,
                  f"INFO start {t_start:.3f} stop {t_stop:.3f}; media {lo:.3f}..{hi:.3f}")
        restricted = [f for f in wire if not oracle_media.is_media_frame(f, port_range(ctx)) or lo - 0.0005 <= f.ts <= hi + 0.0005]
        failures, stats = oracle_media.compare(path, restricted, port_range(ctx), POLICY_DEFAULT, party_ip=party_of(doc, "b2bua"))
        ctx.check(f"{tag}: packets in the file's window match the wire and none inside it is missing", not failures, "\n".join(failures[:8]))
        inner = [f for f in oracle_media.wire_ingress(wire, port_range(ctx)) + oracle_media.wire_egress(wire, port_range(ctx))
                 if party_of(doc, "b2bua") in (f.src, f.dst) and t_start + 0.4 <= f.ts <= t_stop - 0.4]
        ctx.check(f"{tag}: the window between the INFOs is covered", len(inner) > 30 and len(spool) >= len(inner), f"{len(inner)} wire vs {len(spool)} spool")
        ctx.note(f"{tag}: {stats}")
    per_file, wire_sip = harness.verify_sip(ctx, label="midcall-sip", expect_files=2, media_range=port_range(ctx),
                                            enforce_all_wire=False, sidecars=True, allow_empty=True)
    ctx.check("both legs merged, none unmatched", metric_value(info, "merged") == 2 and metric_value(info, "unmatched") == 0,
              f"{ {k: v for k, v in info['metrics'].items() if 'pcap_spool_media' in k} }")
    ctx.check("no orphan engine media file", not [p for p in info["engine_files"] if ".media.pcap" in p], f"{info['engine_files']}")
    msgs = [m for v in per_file.values() for m in v]
    if msgs:
        lo, hi = min(m.ts for m in msgs), max(m.ts for m in msgs)
        failures, _s = oracle_sip.compare("midcall-sip", msgs, wire_sip, window=(lo, hi), window_tolerance=0.0, groups=list(per_file.values()))
        ctx.check("SIP messages of both legs inside the window are identical to the wire and none is missing", not failures, "\n".join(failures[:8]))


@mcase("oracle_selftest")
def _(ctx):
    """The oracles must flag injected faults (positive control + 8 mutations); no processes involved."""
    import oracle_sip
    rng = (20000, 20099)
    payload = lambda seq, pt=0, size=160: gen_media.rtp_packet(seq, 160 * seq, 0xABCD, pt, bytes([seq & 255 or 1]) * size)
    wire_packets = [(1.0 + 0.02 * i, gen_media.udp_frame("127.0.0.3", "127.0.0.1", 6000, 20010, payload(i + 1))) for i in range(5)]
    wire_path = ctx.path("self_wire.pcap")
    pcapio.write_pcap(wire_path, wire_packets)
    wire = pcapio.read_frames(wire_path)

    def spool_from(frames, mutate=None, header_only=True):
        out = []
        for index, (ts, data) in enumerate(frames):
            frame = bytearray(data)
            orig = len(frame)
            if header_only:
                frame = frame[:14 + 20 + 8 + 12]
                # keep IP/UDP lengths and recompute the UDP checksum over the full payload
                full = data[42:]
                src, dst = "127.0.0.3", "127.0.0.1"
                frame[40:42] = struct.pack("!H", oracle_media.udp_checksum(src, dst, 6000, 20010, full))
            item = [ts, bytes(frame), orig]
            if mutate:
                item = mutate(index, item)
            if item:
                out.append(tuple(item))
        return out

    import struct

    def run(name, builder, expect_fail):
        path = ctx.path(f"self_{name}.pcap")
        pcapio.write_pcap(path, builder())
        failures, _ = oracle_media.compare(path, wire, rng, {"audio": "header_only"})
        ctx.check(f"media oracle {'flags' if expect_fail else 'accepts'}: {name}", bool(failures) == expect_fail,
                  "\n".join(failures[:3]) if failures else "no failure reported")

    run("positive control", lambda: spool_from(wire_packets), False)
    run("dropped packet", lambda: spool_from(wire_packets, lambda i, it: None if i == 2 else it), True)
    run("wrong seq", lambda: spool_from(wire_packets, lambda i, it: (it.__setitem__(1, it[1][:44] + b"\x00\x63" + it[1][46:]) or it) if i == 1 else it), True)
    run("payload kept under header_only", lambda: spool_from(wire_packets, lambda i, it: (it.__setitem__(1, wire_packets[i][1]) or it) if i == 3 else it), True)
    run("orig_len lies", lambda: spool_from(wire_packets, lambda i, it: (it.__setitem__(2, it[2] - 1) or it) if i == 0 else it), True)
    run("wrong source port", lambda: spool_from(wire_packets, lambda i, it: (it.__setitem__(1, it[1][:34] + b"\x17\x71" + it[1][36:]) or it) if i == 4 else it), True)
    run("bad udp checksum", lambda: spool_from(wire_packets, lambda i, it: (it.__setitem__(1, it[1][:40] + b"\x12\x34" + it[1][42:]) or it) if i == 1 else it), True)
    run("timestamp shifted 1s", lambda: spool_from(wire_packets, lambda i, it: (it.__setitem__(0, it[0] + 1) or it) if i == 2 else it), True)

    # SIP oracle
    sip = (b"INVITE sip:b@192.0.2.1 SIP/2.0\r\nCall-ID: x1\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n")
    wire_sip_path = ctx.path("self_sipwire.pcap")
    pcapio.write_pcap(wire_sip_path, [(1.0, gen_media.udp_frame("127.0.0.3", "127.0.0.1", 15004, 15000, sip))])
    wire_msgs = oracle_sip.wire_messages(pcapio.read_frames(wire_sip_path))

    def sip_spool(data, src="127.0.0.3", sport=15004, ts=1.0):
        path = ctx.path("self_sip.pcap")
        pcapio.write_pcap(path, [(ts, gen_media.udp_frame(src, "127.0.0.1", sport, 15000, data))])
        return pcapio.sip_messages(pcapio.read_frames(path))

    ok, _ = oracle_sip.compare("self", sip_spool(sip), wire_msgs)
    ctx.check("sip oracle accepts an identical message", not ok, "\n".join(ok))
    for name, args in (("changed byte", dict(data=sip.replace(b"b@", b"c@"))), ("wrong src address", dict(data=sip, src="127.0.0.9")),
                       ("wrong src port", dict(data=sip, sport=15005)), ("timestamp 1s off", dict(data=sip, ts=2.0))):
        failures, _ = oracle_sip.compare("self", sip_spool(**args), wire_msgs)
        ctx.check(f"sip oracle flags: {name}", bool(failures), "no failure reported")
    failures, _ = oracle_sip.compare("self", [], wire_msgs)
    ctx.check("sip oracle flags a wire message missing from the spool", bool(failures), "")

    # SRTP: the rig's own AES/SRTP against FIPS-197, RFC 3711 B.2/B.3 and openssl, then the wire decryptor
    import srtp
    problems = srtp.selftest()
    ctx.check("srtp.py holds every known answer (FIPS-197, RFC 3711 B.2 and B.3, openssl AES-CTR)", not problems, "\n".join(problems))
    party, engine = srtp.Context(bytes(range(16)), bytes(range(14))), srtp.Context(bytes(16), bytes(14))
    srtp_wire = [(1.0 + 0.02 * i, gen_media.udp_frame("127.0.0.3", "127.0.0.1", 6000, 20010, party.protect(payload(i + 1)))) for i in range(3)]
    srtp_path = ctx.path("self_srtp_wire.pcap")
    pcapio.write_pcap(srtp_path, srtp_wire)
    srtp_frames = pcapio.read_frames(srtp_path)
    plain, failures, count = oracle_media.decrypt_wire(srtp_frames, rng, "127.0.0.3", party.inline(), engine.inline())
    ctx.check("wire decryptor recovers the plaintext and the plaintext lengths",
              not failures and count == 3 and [f.payload for f in plain] == [payload(i + 1) for i in range(3)] and
              all(f.udp_len == 8 + len(f.payload) for f in plain), "\n".join(failures))
    _plain, failures, _count = oracle_media.decrypt_wire(srtp_frames, rng, "127.0.0.3", engine.inline(), engine.inline())
    ctx.check("wire decryptor flags SRTP under the wrong key", len(failures) == 3, f"{len(failures)} flagged")
    tampered = [(ts, data[:-1] + bytes([data[-1] ^ 1])) for ts, data in srtp_wire]
    pcapio.write_pcap(srtp_path, tampered)
    _plain, failures, _count = oracle_media.decrypt_wire(pcapio.read_frames(srtp_path), rng, "127.0.0.3", party.inline(), engine.inline())
    ctx.check("wire decryptor flags a tampered authentication tag", len(failures) == 3, f"{len(failures)} flagged")


@mcase("media_sipp_pcap_play_rtp_stream")
def _(ctx):
    """SIPp as the media source (pcap_play / rtp_stream)."""
    ctx.skip("SIPp 3.7.7 here: pcap_play needs a raw IPv4 socket (root, 'Can't create raw IPv4 socket') and the build has no "
             "rtp_stream support; media is driven by pyua.py (UDP sockets, no privilege) instead")


# ------------------------------------------------------------------ SDES-SRTP

def srtp_case(ctx, mode):
    """Caller on SDES-SRTP (RTP/SAVP + a=crypto, RTCP on its own port), callee on plain RTP (srtp_to_rtp)."""
    uac_streams = streams_spec("uac", rtcp="separate")
    uac_streams["audio"]["srtp"] = True
    uas_streams = streams_spec("uas", rtcp="separate")
    info = run_pyua_call(ctx, mode=mode, uac_streams=uac_streams, uas_streams=uas_streams, rtcp="separate",
                         pcap_cfg={"media_payload": dict(FULL_POLICY)},
                         engine_extra={"pcap_spool_dir": ctx.engine_spool_dir, "pcap_audio_max": "full"},
                         env_extra={"PCAP_E2E_PROFILE": "srtp_to_rtp"})
    finish(ctx, info, expect_final=nfiles(mode))
    uac = json.load(open(info["uac_log"])) if os.path.exists(info["uac_log"]) else {}
    keys = (uac.get("srtp") or {}).get("audio") or {}
    ctx.check("the engine answered the caller with RTP/SAVP and an AES_CM_128_HMAC_SHA1_80 a=crypto key",
              bool(keys.get("local")) and bool(keys.get("remote")), f"{keys}")
    if not keys.get("remote"):
        return
    received = uac.get("received", [])
    ctx.check("every datagram the engine sent the caller authenticated and decrypted under the engine's key (SRTP and SRTCP)",
              bool(received) and all(entry.get("auth") == "ok" for entry in received),
              f"{sum(1 for e in received if e.get('auth') == 'ok')}/{len(received)} ok; "
              f"first failure {next((e.get('auth') for e in received if e.get('auth') != 'ok'), None)}")
    wire_frames = pcapio.read_frames(ctx.wire_path)
    sender_ground_truth(ctx, info, wire_frames)
    plain_wire, failures, decrypted = oracle_media.decrypt_wire(wire_frames, port_range(ctx), UAC_IP, keys["local"], keys["remote"])
    ctx.check("every caller-side datagram on the wire is SRTP/SRTCP that verifies under the right key, both directions",
              not failures and decrypted > 0, "\n".join(failures[:8]) or f"{decrypted} decrypted")
    caller_wire = [f for f in wire_frames if f.proto == "udp" and UAC_IP in (f.src, f.dst) and oracle_media.is_media_frame(f, port_range(ctx))]
    ciphertext = {f.payload for f in caller_wire}
    plaintext = {bytes.fromhex(e["plain"]) for e in uac.get("sent", []) if "plain" in e}
    ctx.check("the caller's hop is ciphertext on the wire (no datagram there equals the plaintext the caller protected)",
              bool(caller_wire) and plaintext and not (plaintext & ciphertext), f"{len(caller_wire)} caller-side datagrams")
    files = leg_files(ctx, info)
    ctx.check(f"{nfiles(mode)} final .pcap(s) for the call", len(files) == nfiles(mode), f"{[f for f, _ in files]}")
    for relative, doc in files:
        path = os.path.join(ctx.spool_dir, relative)
        tag = f"srtp[{doc.get('leg', 'call')}]"
        failures, stats = oracle_media.compare(path, plain_wire, port_range(ctx), FULL_POLICY, party_ip=party_of(doc, mode))
        ctx.check(f"{tag}: every packet of this leg matches the DECRYPTED wire (5-tuple, SSRC, seq, ts, PT, plaintext lengths, "
                  f"payload bytes, UDP checksum over the plaintext); none missing", not failures, "\n".join(failures[:15]))
        ctx.note(f"{tag}: {stats}")
        spool_payloads = {f.payload for f in media_frames_in(ctx, path)}
        ctx.check(f"{tag}: no SRTP ciphertext in the file", not (spool_payloads & ciphertext),
                  f"{len(spool_payloads & ciphertext)} ciphertext payloads")
        caller_leg = mode != "b2bua" or doc.get("leg") == "a"
        if caller_leg:
            kinds = stats.get("by_kind", {})
            ctx.check(f"{tag}: caller-side RTP, DTMF and RTCP (decrypted SRTCP) all present, both directions",
                      kinds.get("audio", 0) > 0 and kinds.get("dtmf", 0) > 0 and kinds.get("rtcp", 0) > 0 and
                      0 < stats["of_which_engine_egress"] < stats["matched"], f"{stats}")
        non_vacuous(ctx, path, FULL_POLICY, tag)
        if caller_leg:
            wireshark_reads_decrypted(ctx, path, tag, uac)
    harness.verify_sip(ctx, label="srtp-sip", expect_files=nfiles(mode), media_range=port_range(ctx), expect_media="merged",
                       tshark_extra=WIRESHARK_DECRYPTED)


# The captured SDP still says RTP/SAVP (the SIP is byte-identical to the wire), so by default Wireshark
# sets the stream up as SRTP from it and reads the last 10 plaintext bytes as an auth tag. A capture of
# a secure call is read with SDP conversation setup off and the media port decoded as RTP.
WIRESHARK_DECRYPTED = ("-o", "sdp.establish_conversation:FALSE")


def wireshark_reads_decrypted(ctx, path, tag, uac):
    """tshark, set up as the docs tell an operator, reads the secure leg as plain RTP: no SRTP fields, nothing
    malformed, the RFC 4733 digit the caller sent, every audio payload its full plaintext size."""
    engine_port = next((int(e["dst"][1]) for e in uac.get("sent", []) if not srtp.is_rtcp(bytes.fromhex(e["plain"]))), None)
    if engine_port is None:
        ctx.check(f"{tag}: caller sent RTP to an engine port", False, "")
        return
    args = list(WIRESHARK_DECRYPTED) + ["-d", f"udp.port=={engine_port},rtp", "-d", f"udp.port=={engine_port + 1},rtcp",
                                        "-Y", f"udp.port=={engine_port} || udp.port=={engine_port + 1}", "-V"]
    verbose, stderr = harness.run_tshark(path, args)
    fields, _ = harness.run_tshark(path, list(WIRESHARK_DECRYPTED) + ["-d", f"udp.port=={engine_port},rtp",
                                                                       "-Y", f"udp.port=={engine_port}", "-T", "fields",
                                                                       "-e", "rtp.p_type", "-e", "rtpevent.event_id",
                                                                       "-e", "rtp.payload"])
    rows = [line.split("\t") + ["", "", ""] for line in fields.splitlines()]
    audio = [r for r in rows if r[0] == "0"]
    digits = {r[1] for r in rows if r[0] == "101" and r[1]}
    ctx.check(f"{tag}: tshark (SDP conversation setup off) reads the secure leg as plain RTP: no SRTP fields, none malformed, "
              f"RFC 4733 digit 5, every audio payload 160 bytes, RTCP decoded",
              verbose and "SRTP" not in verbose and "Malformed" not in verbose and digits == {"5"} and audio and
              all(len(r[2].replace(":", "")) == 320 for r in audio) and "Real-time Transport Control Protocol" in verbose,
              f"{len(audio)} audio, digits {sorted(digits)}, SRTP in decode: {'SRTP' in verbose}, "
              f"malformed: {'Malformed' in verbose}; stderr {stderr.strip()[-150:]}")


@mcase("media_b2bua_srtp_sdes_plaintext_both_hops")
def _(ctx):
    """B2BUA, caller SDES-SRTP, callee RTP: the caller's file holds decrypted RTP/RTCP matching the decrypted wire, both directions."""
    srtp_case(ctx, "b2bua")


@mcase("media_proxy_srtp_sdes_plaintext_both_hops")
def _(ctx):
    """Proxy, caller SDES-SRTP, callee RTP: the call's file holds decrypted media for both hops."""
    srtp_case(ctx, "proxy")


def diameter_config(ctx, with_sbi=False):
    """The rig's peer as PCRF (Rx), OCS (Ro) and CDF (Rf), with automatic Rf; with
    `with_sbi`, the rig's PCF/BSF and siphon's callback listener too."""
    def hook(config):
        if with_sbi:
            pcf = f"http://127.0.0.1:{ctx.sbi_peer_port}"
            config["sbi"] = {"npcf_url": pcf, "bsf_url": pcf,
                             "notif_listen": f"127.0.0.1:{ctx.sbi_notif_port}",
                             "notif_uri": f"http://127.0.0.1:{ctx.sbi_notif_port}/sbi/events"}
        config["diameter"] = {
            "origin_host": "siphon.rig.test",
            "origin_realm": "rig.test",
            "watchdog_interval": 30,
            "peers": [{"name": "peer", "host": "127.0.0.1", "port": ctx.diameter_port,
                       "destination_realm": "rig.test"}],
            "routes": [{"application": application, "peers": ["peer"]} for application in ("rx", "ro", "rf")],
        }
        config["ro"] = {"enabled": True, "reauth_interval_secs": 60, "requested_seconds": 60, "charge": "orig",
                        "node_functionality": "pcscf", "peer": "peer"}
        config["rf"] = {"enabled": True, "auto_emit_b2bua": True, "interim_interval_secs": 0,
                        "node_functionality": "pcscf", "peer": "peer"}
    return hook


def wait_for_capabilities(ctx):
    """Wait until siphon's CER reached the peer, so the call finds the peer up."""
    def has_cer():
        try:
            return any(oracle_diameter.command(message)[0] == 257 and inbound
                       for _, inbound, message in oracle_diameter.peer_log(ctx.path("diameter.jsonl")))
        except OSError:
            return False
    ok = harness.wait_for(has_cer, 15)
    ctx.check("siphon opened its Diameter connection (CER at the peer)", ok, "")


def sbi_rows(text):
    """(requests, statuses) of tshark `http2.type == 1` rows of method|path|status,
    a packet's frames comma-joined."""
    requests, statuses = [], []
    for line in text.splitlines():
        method, path, status = (line.split("|") + ["", "", ""])[:3]
        methods = [m for m in method.split(",") if m]
        paths = [p for p in path.split(",") if p]
        requests += list(zip(methods, paths))
        statuses += [int(code) for code in status.split(",") if code]
    return requests, statuses


SBI_FIELDS = ["-Y", "http2.type == 1", "-T", "fields", "-e", "http2.headers.method", "-e", "http2.headers.path",
              "-e", "http2.headers.status", "-E", "separator=|"]


def check_sbi(ctx, a_path, b_path, a_doc):
    """The A-leg file holds the call's SBI exchanges as the PCF logged them and the wire carried them; the
    B-leg file none."""
    entries = [json.loads(line) for line in open(ctx.path("sbi.jsonl"), encoding="utf-8")]
    logged = [(entry["method"], entry["path"]) for entry in entries]
    logged_statuses = [entry["status"] for entry in entries]
    ports = f"tcp.port == {ctx.sbi_peer_port} || tcp.port == {ctx.sbi_notif_port}"
    out, err = harness.run_tshark(a_path, SBI_FIELDS)
    file_requests, file_statuses = sbi_rows(out)
    wire_fields = list(SBI_FIELDS)
    wire_fields[1] = f"http2.type == 1 && ({ports})"
    wire_out, _ = harness.run_tshark(ctx.wire_path, wire_fields)
    wire_requests, wire_statuses = sbi_rows(wire_out)
    ctx.note(f"sbi: file {file_requests} {file_statuses}")
    expected = {("GET", "/nbsf-management/v1/pcfBindings?ipv4Addr=192.0.2.1"),
                ("POST", "/npcf-policyauthorization/v1/app-sessions"),
                ("PATCH", "/npcf-policyauthorization/v1/app-sessions/ue-192.0.2.1"),
                ("POST", "/npcf-policyauthorization/v1/app-sessions/ue-192.0.2.1/delete"),
                ("POST", "/sbi/events/notify")}
    ctx.check("A-leg: Nbsf lookup, Npcf create/update/delete and the PCF's notification, decoded by tshark with no "
              "Decode As (not vacuous)", expected <= set(file_requests), f"{file_requests} {err[-300:]}")
    ctx.check("A-leg: the SBI requests and answers are the ones the PCF logged",
              sorted(file_requests) == sorted(logged) and sorted(file_statuses) == sorted(logged_statuses),
              f"file {file_requests} {file_statuses} vs log {logged} {logged_statuses}")
    ctx.check("A-leg: the same requests and answers the wire carried", sorted(file_requests) == sorted(wire_requests)
              and sorted(file_statuses) == sorted(wire_statuses), f"wire {wire_requests} {wire_statuses}")
    ctx.check("A-leg sidecar counts the SBI messages", a_doc.get("sbi_messages") == 2 * len(logged),
              f"{a_doc.get('sbi_messages')}")
    verbose, _ = harness.run_tshark(a_path, ["-Y", "http2 || json", "-V"])
    ctx.check("tshark: the A-leg's SBI has no malformed field and the bodies are JSON",
              "Malformed" not in verbose and "ascReqData" in verbose, "")
    b_out, _ = harness.run_tshark(b_path, SBI_FIELDS)
    ctx.check("B-leg file holds no SBI (the session names the A-leg)", not b_out.strip(), b_out[:300])


@mcase("media_b2bua_diameter_and_sbi")
def _(ctx):
    """B2BUA call with media, Ro credit (call.ro_authorize), an Rx AAR naming the A-leg, automatic Rf, and an Rx AAR
    naming the B-leg's Call-ID at answer; and an Nbsf lookup plus an Npcf app session for the A-leg (created at
    INVITE, updated at answer, deleted at BYE, with the PCF's notification). Each leg's file holds every Diameter
    message of the sessions bound to it, byte for byte as the peer saw them, and the A-leg's the SBI exchanges as
    the PCF logged them and the wire carried them."""
    ctx.start_sbi_peer()
    ctx.start_diameter_peer()
    info = run_pyua_call(ctx, config_hook=diameter_config(ctx, with_sbi=True),
                         env_extra={"PCAP_E2E_DIAMETER": "1", "PCAP_E2E_SBI": "1",
                                    "PCAP_E2E_SBI_PCF": f"http://127.0.0.1:{ctx.sbi_peer_port}"},
                         after_siphon=lambda: wait_for_capabilities(ctx))
    finish(ctx, info, expect_final=nfiles("b2bua"))
    files = leg_files(ctx, info)
    a_leg = [(relative, doc) for relative, doc in files if doc.get("leg") == "a"]
    b_leg = [(relative, doc) for relative, doc in files if doc.get("leg") != "a"]
    ctx.check("an A-leg and a B-leg file", len(a_leg) == 1 and len(b_leg) == 1, f"{[f for f, _ in files]}")
    if len(a_leg) != 1 or len(b_leg) != 1:
        return
    log_path = ctx.path("diameter.jsonl")
    logged = oracle_diameter.peer_log(log_path)
    sessions = {oracle_diameter.session_id(message) for _, _, message in logged
                if oracle_diameter.command(message)[0] not in oracle_diameter.CONNECTION_COMMANDS}
    sessions.discard(None)
    # The script sends the A-leg's AAR at INVITE and the B-leg's at answer, so
    # the second AAR the peer received is the B-leg's session.
    aars = [oracle_diameter.session_id(message) for _, inbound, message in logged
            if inbound and oracle_diameter.command(message) == (265, True)]
    ctx.check("the peer saw two AARs (A-leg, then B-leg)", len(aars) == 2, f"{aars}")
    if len(aars) != 2:
        return
    legs = (("A-leg", a_leg[0], sessions - {aars[1]},
             {(265, True), (265, False), (258, True), (258, False), (272, True), (272, False), (271, True),
              (271, False)}),
            ("B-leg", b_leg[0], {aars[1]}, {(265, True), (265, False), (258, True), (258, False)}))
    for name, (relative, doc), bound, wanted in legs:
        path = os.path.join(ctx.spool_dir, relative)
        failures, stats = oracle_diameter.compare(path, ctx.wire_path, log_path, ctx.diameter_port, bound)
        ctx.note(f"diameter {name}: {stats}")
        ctx.check(f"{name}: every Diameter message of its sessions is in the file, byte for byte, in order per "
                  "direction, within 50 ms of the peer's time, on the wire's addresses; nothing else",
                  not failures, "\n".join(failures[:12]))
        ctx.check(f"{name}: the expected commands are all there (not vacuous)",
                  wanted <= set(stats["commands"]), f"{stats['commands']}")
        ctx.check(f"{name} sidecar counts the Diameter messages",
                  doc.get("diameter_messages") == stats["spool"], f"{doc.get('diameter_messages')}")
        # On 3868 tshark decodes it as Diameter by itself, as Wireshark will.
        out, err = harness.run_tshark(path, ["-Y", "diameter", "-T", "fields", "-e", "diameter.Session-Id",
                                             "-e", "diameter.cmd.code"])
        rows = [line for line in out.splitlines() if line.strip()]
        ctx.check(f"tshark decodes every Diameter message of the {name} file with no Decode As",
                  len(rows) == stats["spool"], f"{len(rows)} {err[-300:]}")
        verbose, _ = harness.run_tshark(path, ["-V"])
        ctx.check(f"tshark: nothing malformed in the {name} file", "Malformed" not in verbose, "")
    check_sbi(ctx, os.path.join(ctx.spool_dir, a_leg[0][0]), os.path.join(ctx.spool_dir, b_leg[0][0]), a_leg[0][1])
    verify_media_file(ctx, info, POLICY_DEFAULT)
