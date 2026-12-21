"""Building blocks shared by the cases: configs, call drivers, spool verification."""
import json
import os
import time

import oracle_sip
import pcapio
import rig
import sipp_gen
from rig import SIPHON_IP, UAC_IP, UAS_IP

SCRIPTS = os.path.join(rig.HERE, "scripts")


def siphon_config(ctx, mode="b2bua", default="off", transports=("udp",), media=None, pcap=None,
                  b2bua=None, capture=True, extra=None):
    """Base siphon config for a case. media: None | dict(address=..., ...)."""
    listen = {"udp": [f"{SIPHON_IP}:{ctx.siphon_port}"]}
    if "tcp" in transports:
        listen["tcp"] = [f"{SIPHON_IP}:{ctx.siphon_port}"]
    if "tls" in transports:
        listen["tls"] = [f"{SIPHON_IP}:{ctx.siphon_tls_port}"]
    if "ws" in transports:
        listen["ws"] = [f"{SIPHON_IP}:{ctx.siphon_ws_port}"]
    if "wss" in transports:
        listen["wss"] = [f"{SIPHON_IP}:{ctx.siphon_wss_port}"]
    config = {
        "listen": listen,
        "domain": {"local": ["siphon.test"]},
        "advertised_address": SIPHON_IP,
        "script": {"path": os.path.join(SCRIPTS, f"{mode}_route.py"), "reload": "sighup"},
        "metrics": {"prometheus": {"listen": f"127.0.0.1:{ctx.metrics_port}", "path": "/metrics"}},
        "log": {"level": "info", "format": "pretty"},
        "server": {"drain_secs": 1},
    }
    if "tls" in transports or "wss" in transports:
        cert, key = rig.ensure_tls_material(ctx.dir)
        config["tls"] = {"certificate": cert, "private_key": key}
    if capture:
        block = {"directory": ctx.spool_dir, "default": default,
                 "retention": {"max_age_hours": 0, "max_total_size_mb": 0, "sweep_interval_secs": 300}}
        block.update(pcap or {})
        config["capture"] = {"pcap": block}
    if media is not None:
        config["media"] = {"backend": "siphon-rtp", "siphon_rtp": {
            "address": f"127.0.0.1:{ctx.engine_control_port}", "timeout_ms": 3000}}
        config["media"].update({k: v for k, v in media.items() if k != "address"})
    if b2bua:
        config["b2bua"] = b2bua
    if extra:
        config.update(extra)
    return config


def call_env(capture="", media=False):
    env = {"PCAP_E2E_MEDIA": "1" if media else ""}
    if capture:
        env["PCAP_E2E_CAPTURE"] = capture
    return env


def sipp_common(ctx, transport, local_ip, port):
    flag = {"udp": "u1", "tcp": "t1", "tls": "l1"}[transport]
    return ["-t", flag, "-i", local_ip, "-p", port]


def run_uas(ctx, transport="udp", xml=None, calls=1):
    return ctx.sipp("uas", xml or sipp_gen.uas_xml(), sipp_common(ctx, transport if transport != "tls" else "udp", UAS_IP, ctx.uas_port)
                    + ["-m", calls, "-timeout", 40], background=True)


def run_uac(ctx, transport="udp", xml=None, calls=1, leg_transport=None, rate=2, timeout=40):
    """UAC to siphon; the Request-URI names the UAS and carries its transport."""
    port = {"udp": ctx.siphon_port, "tcp": ctx.siphon_port, "tls": ctx.siphon_tls_port}[transport]
    args = sipp_common(ctx, transport, UAC_IP, ctx.uac_port) + ["-rsa", f"{SIPHON_IP}:{port}", "-m", calls, "-r", rate,
                                                              "-timeout", timeout, f"{UAS_IP}:{ctx.uas_port}"]
    return ctx.sipp("uac", xml or sipp_gen.uac_xml(ruri_param=_ruri_param(leg_transport or ("tcp" if transport == "tcp" else "udp"))),
                    args, timeout=timeout + 10)


def _ruri_param(leg_transport):
    return ";transport=tcp" if leg_transport == "tcp" else ";transport=udp"


def wait_for(predicate, timeout, interval=0.2):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if predicate():
            return True
        time.sleep(interval)
    return predicate()


def spool_files(ctx):
    return rig.list_spool(ctx.spool_dir) if os.path.isdir(ctx.spool_dir) else {}


def finals(files):
    return sorted(path for path in files if path.endswith(".pcap") and not path.endswith(".media.pcap"))


def settle_spool(ctx, expect_final=1, timeout=12):
    """Wait until expect_final finished .pcap files exist and no .part / .merge.part remains."""
    def done():
        files = spool_files(ctx)
        parts = [path for path in files if ".part" in path]
        sidecars = all(path[:-5] + ".json" in files for path in finals(files))
        return len(finals(files)) >= expect_final and not parts and sidecars
    wait_for(done, timeout)
    return spool_files(ctx)


def folder_ok(ctx, relative, when):
    """YYYY-MM-DD/HH (UTC) folder must match the call time window `when` (a (t0, t1) pair)."""
    parts = relative.split(os.sep)
    if len(parts) < 3:
        return False, f"{relative}: not in a day/hour folder"
    allowed = {time.strftime("%Y-%m-%d/%H", time.gmtime(when[0])), time.strftime("%Y-%m-%d/%H", time.gmtime(when[1]))}
    return "/".join(parts[:2]) in allowed, f"folder {'/'.join(parts[:2])} vs UTC {sorted(allowed)}"


def run_tshark(path, args):
    """tshark over a copy of path (tshark is confined and cannot read the run directory): (stdout, stderr)."""
    import shutil
    import subprocess
    import tempfile
    work = tempfile.mkdtemp(prefix="pcap-e2e-tshark-")
    try:
        copy = os.path.join(work, "x.pcap")
        shutil.copy(path, copy)
        result = subprocess.run(["tshark", "-r", copy] + list(args), capture_output=True, text=True,
                                env={"HOME": work, "PATH": os.environ["PATH"]}, timeout=60)
        return result.stdout, result.stderr
    finally:
        shutil.rmtree(work, ignore_errors=True)


def tshark_sip_check(ctx, path, expected_messages, extra=()):
    """Third-party decode: tshark must read every message as SIP, none malformed, Call-IDs as expected."""
    decode = list(extra)
    for port in (ctx.siphon_port, ctx.siphon_tls_port, ctx.siphon_ws_port, ctx.siphon_wss_port, ctx.uas_port, ctx.uac_port, ctx.uac_port + 10):
        decode += ["-d", f"udp.port=={port},sip", "-d", f"tcp.port=={port},sip"]
    stdout, stderr = run_tshark(path, ["-T", "fields", "-e", "sip.Call-ID", "-e", "_ws.malformed", "-e", "sip.CSeq"] + decode)
    rows = [line.split("\t") for line in stdout.splitlines()]
    rows = [r + [""] * (3 - len(r)) for r in rows]
    decoded = [r for r in rows if r[0]]
    malformed = [r for r in rows if r[1]]
    ids = sorted({r[0] for r in decoded})
    expected_ids = sorted({m.call_id for m in expected_messages})
    ok = len(decoded) == len(expected_messages) and not malformed and ids == expected_ids
    return ok, (f"tshark decoded {len(decoded)} SIP packets (we parsed {len(expected_messages)}), "
                f"{len(malformed)} malformed, Call-IDs {ids} vs {expected_ids}; stderr: {stderr.strip()[-200:]}")


def parse_rfc3339(text):
    import datetime
    return datetime.datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp()


def check_sidecars(ctx, label, per_file, known=(), expect_media=None, media_range=None, expect_legs=None,
                   allow_empty=False):
    """Sidecar JSON next to every pcap: present, 0600, consistent with the file, the call and the wire."""
    import json
    files = spool_files(ctx)
    jsons = [p for p in files if p.endswith(".json") and p not in known]
    pcaps = [p for p in finals(files) if p not in known]
    orphan = [p for p in jsons if p[:-5] + ".pcap" not in files]
    ctx.check(f"{label}: no sidecar without its pcap, no .json.part", not orphan, f"{orphan}")
    missing = [p for p in pcaps if p[:-5] + ".json" not in files]
    ctx.check(f"{label}: a sidecar next to every pcap", not missing, f"{missing}")
    calls = {}
    problems = []
    for relative in pcaps:
        sidecar = relative[:-5] + ".json"
        if sidecar not in files:
            continue
        full = os.path.join(ctx.spool_dir, sidecar)
        mode = os.stat(full).st_mode & 0o777
        if mode != 0o600:
            problems.append(f"{sidecar}: mode {mode:04o}")
        try:
            doc = json.load(open(full))
        except ValueError as error:
            problems.append(f"{sidecar}: not JSON ({error})")
            continue
        messages = per_file.get(relative, [])
        ids = {m.call_id for m in messages}
        if allow_empty and not messages:
            if doc.get("packets") != 0:
                problems.append(f"{sidecar}: empty file but packets {doc.get('packets')}")
        elif doc.get("sip_call_id") not in ids or len(ids) != 1:
            problems.append(f"{sidecar}: sip_call_id {doc.get('sip_call_id')!r} vs Call-IDs in the file {sorted(ids)}")
        if doc.get("file") != os.path.basename(relative):
            problems.append(f"{sidecar}: file {doc.get('file')!r} != {os.path.basename(relative)}")
        if doc.get("packets") != len(messages) and not (allow_empty and not messages):
            problems.append(f"{sidecar}: packets {doc.get('packets')} != SIP messages in the file {len(messages)}")
        if doc.get("dropped") != 0:
            problems.append(f"{sidecar}: dropped {doc.get('dropped')}")
        if messages:
            try:
                started, ended = parse_rfc3339(doc["started"]), parse_rfc3339(doc["ended"])
                if abs(started - messages[0].ts) > 0.25:
                    problems.append(f"{sidecar}: started {doc['started']} is {started - messages[0].ts:+.3f}s from the first message")
                if ended < messages[-1].ts - 0.01:
                    problems.append(f"{sidecar}: ended {doc['ended']} is before the last message")
            except (KeyError, ValueError) as error:
                problems.append(f"{sidecar}: bad started/ended ({error!r})")
        media_frames = 0
        if media_range:
            media_frames = len([f for f in pcapio.read_frames(os.path.join(ctx.spool_dir, relative))
                                if f.proto == "udp" and (media_range[0] <= f.sport <= media_range[1] or media_range[0] <= f.dport <= media_range[1])])
        if doc.get("media") not in ("merged", "sip_only", "left_separate", "engine_refused", "missing"):
            problems.append(f"{sidecar}: media {doc.get('media')!r} not a documented outcome")
        if doc.get("media") == "merged" and doc.get("media_packets") != media_frames:
            problems.append(f"{sidecar}: media_packets {doc.get('media_packets')} != media frames in the pcap {media_frames}")
        if doc.get("media") != "merged" and media_frames:
            problems.append(f"{sidecar}: media {doc.get('media')} but the pcap holds {media_frames} media frames")
        if expect_media is not None:
            want = expect_media.get(doc.get("leg"), expect_media.get("*")) if isinstance(expect_media, dict) else expect_media
            if want is not None and doc.get("media") != want:
                problems.append(f"{sidecar}: media {doc.get('media')!r}, expected {want!r}")
        calls.setdefault(doc.get("call_id"), []).append((relative, doc))
    ctx.check(f"{label}: sidecars are 0600 and consistent with their pcap (sip_call_id, file, packets, dropped, started/ended, media)",
              not problems, "\n".join(problems[:10]))
    legs_problems = []
    for call_id, items in calls.items():
        authority = [d for _r, d in items if d.get("leg") in ("a", "proxy")]
        if len(authority) != 1:
            legs_problems.append(f"call {call_id}: {len(authority)} sidecars with leg a/proxy")
            continue
        if authority[0].get("sip_call_id") != call_id:
            legs_problems.append(f"call {call_id}: the a/proxy sidecar's sip_call_id is {authority[0].get('sip_call_id')}")
        listed = sorted((leg.get("sip_call_id"), leg.get("file")) for leg in authority[0].get("legs", []))
        actual = sorted((d.get("sip_call_id"), os.path.basename(r)) for r, d in items)
        if listed != actual:
            legs_problems.append(f"call {call_id}: A-leg legs[] {listed} != files on disk {actual}")
        legs_in_order = [d.get("leg") for _r, d in sorted(items, key=lambda x: x[1].get("started", ""))]
        if len({d.get("leg") for _r, d in items}) != len(items):
            legs_problems.append(f"call {call_id}: duplicate leg names")
    ctx.check(f"{label}: the A-leg sidecar's legs[] lists exactly the call's files, call_id is the A-leg Call-ID",
              not legs_problems, "\n".join(legs_problems[:6]))
    if expect_legs is not None:
        got = sorted(d.get("leg") for items in calls.values() for _r, d in items)
        ctx.check(f"{label}: legs present {expect_legs}", got == sorted(expect_legs), f"{got}")
    return calls


def verify_sip(ctx, label="spool", expect_files=None, tls_ports=(), ws_ports=(), encrypted_ports=(),
               exclude=None, window=None, enforce_all_wire=True, known=(), allow_missing=None, window_tolerance=None,
               media_range=None, expect_media=None, expect_legs=None, sidecars=True, allow_empty=False, tshark_extra=()):
    """Compare every final spool file with the wire. Records checks on ctx; returns spool messages per file."""
    files = spool_files(ctx)
    finals_list = [p for p in finals(files) if p not in known]
    if expect_files is not None:
        ctx.check(f"{label}: {expect_files} final .pcap file(s)", len(finals_list) == expect_files,
                  f"found {finals_list}")
    ctx.check(f"{label}: no .part / .merge.part left", not [p for p in files if ".part" in p],
              f"{[p for p in files if '.part' in p]}")
    wire_frames = pcapio.read_frames(ctx.wire_path)
    wire = oracle_sip.wire_messages(wire_frames, tls_ports=tls_ports, ws_ports=ws_ports)
    if exclude:
        wire = [m for m in wire if not exclude(m)]
    ctx.check(f"{label}: wire capture holds SIP messages", len(wire) > 0, f"{len(wire)} wire SIP messages")
    all_spool = []
    per_file = {}
    for relative in finals_list:
        frames, messages, problems = oracle_sip.read_spool_messages(os.path.join(ctx.spool_dir, relative), media_range)
        ctx.check(f"{label}: {os.path.basename(relative)} frame integrity", not problems, "; ".join(problems[:5]))
        per_file[relative] = messages
        ok, detail = tshark_sip_check(ctx, os.path.join(ctx.spool_dir, relative), messages, extra=tshark_extra)
        ctx.check(f"{label}: {os.path.basename(relative)} independent decode by tshark agrees", ok, detail)
        all_spool.extend(messages)
    ctx.check(f"{label}: spool holds SIP messages", len(all_spool) > 0, f"{len(all_spool)}")
    # one pcap per leg: every file holds exactly one Call-ID, and a Call-ID lives in one file only
    owner = {}
    bad = []
    for relative, msgs in per_file.items():
        ids = {m.call_id for m in msgs}
        if allow_empty and not msgs:
            sidecar_path = os.path.join(ctx.spool_dir, relative[:-5] + ".json")
            try:
                owner[json.load(open(sidecar_path))["sip_call_id"]] = os.path.basename(relative)
            except (OSError, ValueError, KeyError):
                bad.append(f"{os.path.basename(relative)} is empty and has no readable sidecar")
            continue
        if len(ids) != 1:
            bad.append(f"{os.path.basename(relative)} holds Call-IDs {sorted(ids)}")
        for cid in ids:
            if cid in owner:
                bad.append(f"Call-ID {cid} is in {owner[cid]} and {os.path.basename(relative)}")
            owner[cid] = os.path.basename(relative)
    wire_ids = {m.call_id for m in wire if m.call_id}
    unowned = sorted(wire_ids - set(owner))
    ctx.check(f"{label}: each file holds only its own leg's Call-ID, and every wire Call-ID of the run has a file",
              not bad and not unowned, "; ".join(bad[:5]) + (f" no file for {unowned}" if unowned else ""))
    if sidecars:
        check_sidecars(ctx, label, per_file, known=known, expect_media=expect_media, media_range=media_range,
                       expect_legs=expect_legs, allow_empty=allow_empty)
    if all_spool and enforce_all_wire:
        failures, stats = oracle_sip.compare(label, all_spool, wire, encrypted_ports=encrypted_ports, window=window,
                                             groups=list(per_file.values()), allow_missing=allow_missing,
                                             window_tolerance=window_tolerance)
        ctx.check(f"{label}: every spool message is on the wire, byte-identical, same 5-tuple, no wire message missing",
                  not failures, "\n".join(failures[:12]))
        ctx.note(f"{label}: {stats}")
    return per_file, wire
