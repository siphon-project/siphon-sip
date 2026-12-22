"""Process and run-directory management for the pcap spool e2e rig.

Everything here starts native processes on this host: siphon, siphon-rtp (userspace UDP
datapath), SIPp and dumpcap (via `sg wireshark`, no sudo). Only processes started here
are ever signalled, by pid / process group.
"""
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import time
import urllib.request

import pcapio

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
# Binaries and the run directory come from the environment; the defaults are the
# repo's own release build, a siphon-rtp on PATH and a folder under target/.
SIPHON_BIN = os.environ.get("PCAP_E2E_SIPHON", os.path.join(REPO, "target", "release", "siphon"))
ENGINE_BIN = os.environ.get("PCAP_E2E_ENGINE") or shutil.which("siphon-rtp") or "siphon-rtp"
# The loopback PCF/BSF (`cargo build --release --example pcap_e2e_sbi_peer`).
SBI_PEER_BIN = os.environ.get("PCAP_E2E_SBI_PEER",
                              os.path.join(REPO, "target", "release", "examples", "pcap_e2e_sbi_peer"))
RUNS_ROOT = os.environ.get("PCAP_E2E_RUNS", os.path.join(REPO, "target", "pcap-e2e-runs"))

SIP_PORT_LO, SIP_PORT_HI = 15000, 16999
MEDIA_PORT_LO, MEDIA_PORT_HI = 20000, 25999
# The Diameter peer sits on the IANA port, so Wireshark decodes the files as
# Diameter with no Decode As; only the Diameter case starts it.
DIAMETER_PORT = 3868
CAPTURE_FILTER = (
    f"(udp or tcp) and (portrange {SIP_PORT_LO}-{SIP_PORT_HI} or portrange {MEDIA_PORT_LO}-{MEDIA_PORT_HI}"
    f" or port {DIAMETER_PORT})"
)

# loopback aliases: a distinct address per role makes a wrong address observable
UAC_IP = "127.0.0.3"
SIPHON_IP = "127.0.0.1"
UAS_IP = "127.0.0.2"


class Check:
    def __init__(self, name, ok, detail=""):
        self.name, self.ok, self.detail = name, bool(ok), detail


class Skipped(Exception):
    pass


def python_library_dir():
    """Directory holding libpython3.14t (a free-threaded siphon build links it dynamically), or None."""
    import shutil
    import sysconfig
    if os.environ.get("PCAP_E2E_LIBPYTHON_DIR"):
        return os.environ["PCAP_E2E_LIBPYTHON_DIR"]
    interpreter = shutil.which("python3.14t")
    if not interpreter:
        return None
    try:
        out = subprocess.run([interpreter, "-c", "import sysconfig;print(sysconfig.get_config_var('LIBDIR'))"],
                             capture_output=True, text=True, timeout=10).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return None
    return out if out and os.path.exists(os.path.join(out, "libpython3.14t.so.1.0")) else None


class Ctx:
    """One case's workspace and process set."""

    def __init__(self, run_dir, name, index):
        self.name = name
        self.index = index
        self.dir = os.path.join(run_dir, name)
        os.makedirs(self.dir, exist_ok=True)
        self.bin_dir = os.path.join(run_dir, "bin")
        self.siphon_bin = os.path.join(self.bin_dir, "siphon")
        self.engine_bin = os.path.join(self.bin_dir, "siphon-rtp")
        self.checks = []
        self.notes = []
        self.procs = []  # (label, Popen)
        self.sip_base = SIP_PORT_LO + 20 * index
        self.media_base = MEDIA_PORT_LO + 100 * index
        self.wire_path = os.path.join(self.dir, "wire.pcap")
        self.spool_dir = os.path.join(self.dir, "spool")
        self.engine_spool_dir = os.path.join(self.dir, "engine-spool")
        self._capture = None
        self.t_start = time.time()

    # ports ---------------------------------------------------------------
    @property
    def siphon_port(self):
        return self.sip_base

    @property
    def siphon_tls_port(self):
        return self.sip_base + 1

    @property
    def siphon_ws_port(self):
        return self.sip_base + 2

    @property
    def siphon_wss_port(self):
        return self.sip_base + 5

    @property
    def uas_port(self):
        return self.sip_base + 3

    @property
    def uac_port(self):
        return self.sip_base + 4

    @property
    def diameter_port(self):
        """The rig's Diameter peer, on the IANA Diameter port (RFC 6733)."""
        return DIAMETER_PORT

    @property
    def sbi_peer_port(self):
        """The rig's PCF/BSF, inside the capture filter's SIP range."""
        return self.sip_base + 7

    @property
    def sbi_notif_port(self):
        """siphon's PCF callback listener, inside the capture filter's SIP range."""
        return self.sip_base + 8

    # control / metrics ports stay outside the capture filter ranges
    @property
    def metrics_port(self):
        return 26000 + 10 * self.index

    @property
    def engine_control_port(self):
        return 26001 + 10 * self.index

    @property
    def engine_metrics_port(self):
        return 26002 + 10 * self.index

    # checks --------------------------------------------------------------
    def check(self, name, ok, detail=""):
        self.checks.append(Check(name, ok, detail))
        return bool(ok)

    def note(self, text):
        self.notes.append(text)

    def skip(self, reason):
        raise Skipped(reason)

    # files ---------------------------------------------------------------
    def path(self, *parts):
        return os.path.join(self.dir, *parts)

    def write(self, name, content):
        target = self.path(name)
        os.makedirs(os.path.dirname(target), exist_ok=True)
        with open(target, "w") as handle:
            handle.write(content)
        return target

    # processes -----------------------------------------------------------
    def _spawn(self, label, argv, env=None, cwd=None, new_session=True):
        log = open(self.path(f"{label}.log"), "wb")
        merged = dict(os.environ)
        if env:
            merged.update(env)
        proc = subprocess.Popen(argv, stdout=log, stderr=subprocess.STDOUT, env=merged,
                                cwd=cwd or self.dir, start_new_session=new_session)
        self.procs.append((label, proc))
        return proc

    def start_wire_capture(self):
        command = f'exec dumpcap -q -i lo -F pcap -f "{CAPTURE_FILTER}" -w {self.wire_path}'
        proc = self._spawn("dumpcap", ["sg", "wireshark", "-c", command])
        deadline = time.time() + 8
        while time.time() < deadline:
            if os.path.exists(self.wire_path) and os.path.getsize(self.wire_path) >= 24:
                break
            if proc.poll() is not None:
                raise RuntimeError(f"dumpcap exited early (rc={proc.returncode}); see {self.path('dumpcap.log')}")
            time.sleep(0.1)
        else:
            raise RuntimeError("dumpcap never created its output file")
        time.sleep(0.5)
        self._capture = proc

    def stop_wire_capture(self):
        proc = self._capture
        if proc is None:
            return
        time.sleep(0.6)  # let the kernel ring drain
        self._signal_group(proc, signal.SIGINT)
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self._signal_group(proc, signal.SIGTERM)
            proc.wait(timeout=5)
        self._capture = None

    @staticmethod
    def _signal_group(proc, sig):
        if proc.poll() is not None:
            return
        try:
            os.killpg(proc.pid, sig)
        except ProcessLookupError:
            pass

    def start_siphon(self, config, env=None, label="siphon"):
        config_path = self.write(f"{label}.yaml", json.dumps(config, indent=1))
        environment = {"PYO3_PYTHON": "python3", "RUST_BACKTRACE": "1"}
        library_dir = python_library_dir()
        if library_dir:
            existing = os.environ.get("LD_LIBRARY_PATH", "")
            environment["LD_LIBRARY_PATH"] = library_dir + (":" + existing if existing else "")
        if env:
            environment.update(env)
        proc = self._spawn(label, [self.siphon_bin, "-c", config_path], env=environment)
        self.wait_http(self.metrics_port, "/metrics", proc, 25)
        return proc

    def start_diameter_peer(self):
        """The stdlib PCRF/OCS/CDF (diameter_peer.py) on 127.0.0.1, logging every
        message it reads and writes to diameter.jsonl."""
        proc = self._spawn("diameter_peer", [sys.executable, "-I", os.path.join(HERE, "diameter_peer.py"),
                                             "127.0.0.1", str(self.diameter_port), self.path("diameter.jsonl")])
        deadline = time.time() + 8
        while time.time() < deadline:
            try:
                socket.create_connection(("127.0.0.1", self.diameter_port), timeout=0.5).close()
                return proc
            except OSError:
                if proc.poll() is not None:
                    break
                time.sleep(0.1)
        raise RuntimeError("diameter peer did not start")

    def start_sbi_peer(self):
        """The loopback PCF/BSF (sbi_peer.rs) on 127.0.0.1, logging every
        exchange to sbi.jsonl."""
        proc = self._spawn("sbi_peer", [SBI_PEER_BIN, f"127.0.0.1:{self.sbi_peer_port}", self.path("sbi.jsonl")])
        deadline = time.time() + 8
        while time.time() < deadline:
            try:
                socket.create_connection(("127.0.0.1", self.sbi_peer_port), timeout=0.5).close()
                return proc
            except OSError:
                if proc.poll() is not None:
                    break
                time.sleep(0.1)
        raise RuntimeError("sbi peer did not start")

    def start_engine(self, extra=None, label="engine", node_id="e2e-node"):
        config = {
            "control": f"127.0.0.1:{self.engine_control_port}",
            "relay_bind_ip": "127.0.0.1",
            "port_min": self.media_base,
            "port_max": self.media_base + 99,
            "node_id": node_id,
            "metrics_addr": f"127.0.0.1:{self.engine_metrics_port}",
        }
        config.update(extra or {})
        config_path = self.write(f"{label}.yaml", json.dumps(config, indent=1))
        proc = self._spawn(label, [self.engine_bin, "--config", config_path])
        self.wait_http(self.engine_metrics_port, "/healthz", proc, 20)
        return proc

    def wait_http(self, port, path, proc, timeout):
        deadline = time.time() + timeout
        while time.time() < deadline:
            if proc.poll() is not None:
                raise RuntimeError(f"process exited early rc={proc.returncode}; see its log in {self.dir}")
            try:
                urllib.request.urlopen(f"http://127.0.0.1:{port}{path}", timeout=1).read()
                return
            except Exception:
                time.sleep(0.2)
        raise RuntimeError(f"no answer on 127.0.0.1:{port}{path} in {timeout}s")

    def metrics(self, port=None):
        body = urllib.request.urlopen(f"http://127.0.0.1:{port or self.metrics_port}/metrics", timeout=3).read().decode()
        return parse_metrics(body)

    def stop_proc(self, proc, grace=10):
        if proc.poll() is None:
            self._signal_group(proc, signal.SIGTERM)
            try:
                proc.wait(timeout=grace)
            except subprocess.TimeoutExpired:
                self._signal_group(proc, signal.SIGKILL)
                proc.wait(timeout=5)

    def kill_proc(self, proc):
        self._signal_group(proc, signal.SIGKILL)
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass

    def sipp(self, label, scenario_xml, args, timeout=60, background=False):
        scenario = self.write(f"{label}.xml", scenario_xml)
        argv = ["sipp", "-sf", scenario, "-trace_msg", "-message_file", self.path(f"{label}.msg.log"),
                "-trace_err", "-error_file", self.path(f"{label}.err.log"), "-nostdin"] + [str(a) for a in args]
        # SIPp needs its own cacert/cakey for TLS in cwd
        proc = self._spawn(label, argv, cwd=self.dir)
        if background:
            time.sleep(0.6)
            return proc
        try:
            proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            self.kill_proc(proc)
            self.check(f"{label} finished within {timeout}s", False, "killed after timeout")
        return proc

    def cleanup(self):
        for label, proc in reversed(self.procs):
            if proc.poll() is None:
                self._signal_group(proc, signal.SIGTERM)
        deadline = time.time() + 6
        for label, proc in self.procs:
            while proc.poll() is None and time.time() < deadline:
                time.sleep(0.1)
            if proc.poll() is None:
                self._signal_group(proc, signal.SIGKILL)


def parse_metrics(body):
    out = {}
    for line in body.splitlines():
        if not line or line.startswith("#"):
            continue
        name, _, value = line.rpartition(" ")
        try:
            out[name] = float(value)
        except ValueError:
            pass
    return out


def metric(values, name, **labels):
    """Sum matching samples of a metric (labels subset-matched)."""
    total = 0.0
    for key, value in values.items():
        base, _, rest = key.partition("{")
        if base != name:
            continue
        if all(f'{label}="{want}"' in rest for label, want in labels.items()):
            total += value
    return total


def prepare_run_dir():
    stamp = time.strftime("%Y%m%dT%H%M%S", time.gmtime())
    run_dir = os.path.join(RUNS_ROOT, stamp)
    os.makedirs(os.path.join(run_dir, "bin"), exist_ok=True)
    for source, target in ((SIPHON_BIN, "siphon"), (ENGINE_BIN, "siphon-rtp")):
        if not os.path.exists(source):
            raise RuntimeError(f"missing binary {source}; build it first (see README.md)")
        shutil.copy2(source, os.path.join(run_dir, "bin", target))
    return run_dir


def ensure_tls_material(directory):
    """cacert.pem / cakey.pem for SIPp, and siphon's cert pair (one self-signed cert serves all)."""
    cert, key = os.path.join(directory, "cacert.pem"), os.path.join(directory, "cakey.pem")
    if not os.path.exists(cert):
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", cert,
                        "-days", "2", "-subj", "/CN=pcap-e2e.invalid"], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return cert, key


def list_spool(root):
    """{relative path: size} for every file under a spool root."""
    found = {}
    for current, _dirs, files in os.walk(root):
        for name in files:
            full = os.path.join(current, name)
            found[os.path.relpath(full, root)] = os.path.getsize(full)
    return found
