# Copyright 2026 Avnet, Inc.
# SPDX-License-Identifier: Apache-2.0
"""Launcher process-tree tests, including real Windows console interruption."""

import argparse
import os
from pathlib import Path
import queue
import signal
import socket
import subprocess
import sys
import threading
import time
import uuid

import pytest

from mqtts_demo_helper import launcher
from mqtts_demo_helper.launcher import _ProcessTreeJob
from mqtts_demo_helper.profiles import parse_broker_profile

windows_only = pytest.mark.skipif(os.name != "nt", reason="Windows console/job behaviour")
ROOT = Path(__file__).resolve().parents[1]


def _processes_with(marker: str) -> list[int]:
    """Return PIDs whose command line contains the unique marker (never this process or its query)."""
    script = (
        "Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -and $_.CommandLine.Contains($env:TEST_MARKER) } "
        "| ForEach-Object { $_.ProcessId }"
    )
    result = subprocess.run(
        ["powershell", "-NoProfile", "-Command", script],
        capture_output=True, text=True, env={**os.environ, "TEST_MARKER": marker},
    )
    return [int(line) for line in result.stdout.split() if int(line) != os.getpid()]


def _kill_marked(marker: str) -> None:
    for pid in _processes_with(marker):
        subprocess.run(["taskkill", "/F", "/T", "/PID", str(pid)], capture_output=True)


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@windows_only
def test_job_terminates_redirector_and_interpreter():
    marker = f"jobmarker-{uuid.uuid4().hex}"
    job = _ProcessTreeJob()
    process = subprocess.Popen([sys.executable, "-c", f"import time;time.sleep(60)#{marker}"])
    try:
        job.assign(process)
        expected = 2 if sys.prefix != sys.base_prefix else 1
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline and len(_processes_with(marker)) < expected:
            time.sleep(0.2)
        assert len(_processes_with(marker)) >= expected
        job.terminate()
        assert process.wait(timeout=10) == 1
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and _processes_with(marker):
            time.sleep(0.2)
        assert _processes_with(marker) == []
    finally:
        _kill_marked(marker)
        job.close()


@windows_only
def test_job_reports_use_after_close_and_close_is_idempotent():
    job = _ProcessTreeJob()
    job.close()
    job.close()
    with pytest.raises(OSError):
        job.terminate()
    with pytest.raises(OSError):
        job.assign(None)  # type: ignore[arg-type]


@windows_only
def test_job_assign_failure_is_raised():
    job = _ProcessTreeJob()

    class NoHandle:
        pass

    try:
        with pytest.raises(OSError):
            job.assign(NoHandle())  # type: ignore[arg-type]
    finally:
        job.close()


def test_child_is_registered_before_job_assignment(monkeypatch, tmp_path):
    class FakeProcess:
        stdout = None

    process = FakeProcess()
    monkeypatch.setattr(launcher.subprocess, "Popen", lambda *a, **k: process)

    class FailingJob:
        def assign(self, proc):
            raise OSError("assign failed")

    args = argparse.Namespace(
        tls_profile=[parse_broker_profile("rsa")],
        debug=False,
        mode="generic", client_ca=tmp_path, echo_delay=1.0, host="127.0.0.1", broker_pki=tmp_path,
        rsa_key_size=2048, ecdsa_curve="secp256r1",
    )
    children: dict = {}
    with pytest.raises(OSError, match="assign failed"):
        launcher._spawn_children(args, children, [], queue.Queue(), FailingJob())
    assert list(children.values()) == [process]


@windows_only
@pytest.mark.parametrize("debug", [False, True])
def test_launcher_shuts_down_on_ctrl_break_without_orphans(temporary_pki, tmp_path, debug):
    marker = f"launcher-marker-{uuid.uuid4().hex}"
    broker_pki = tmp_path / marker / "broker-pki"
    ports = (_free_port(), _free_port())
    command = [
        sys.executable, "-u", str(ROOT / "mqtts_demo_broker.py"),
        "--client-ca", str(temporary_pki.client_ca), "--broker-pki", str(broker_pki),
        "--tls-profile", f"rsa:TLS1.3:{ports[0]}", "--tls-profile", f"ecdsa:TLS1.3:{ports[1]}",
        "--log-file", str(tmp_path / "broker.log"),
    ]
    if debug:
        command.append("--debug")
    env = {**os.environ, "PYTHONPATH": str(ROOT / "src")}
    process = subprocess.Popen(
        command, cwd=ROOT, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        creationflags=subprocess.CREATE_NEW_PROCESS_GROUP,
    )
    lines: queue.Queue[str] = queue.Queue()
    log: list[str] = []

    def pump() -> None:
        for line in process.stdout:
            lines.put(line)

    threading.Thread(target=pump, daemon=True).start()
    try:
        listening = 0
        deadline = time.monotonic() + 60
        while listening < 2:
            assert time.monotonic() < deadline, "".join(log)
            try:
                line = lines.get(timeout=1)
            except queue.Empty:
                continue
            log.append(line)
            listening += " SNI: " in line
        assert len(_processes_with(marker)) >= 3  # launcher plus both brokers
        process.send_signal(signal.CTRL_BREAK_EVENT)
        assert process.wait(timeout=30) == 0
        time.sleep(0.5)
        while not lines.empty():
            log.append(lines.get_nowait())
        output = "".join(log)
        assert f"[RSA-2048:TLS1.3:{ports[0]}] [INFO]" in output
        assert f"[ECDSA-secp256r1:TLS1.3:{ports[1]}] [INFO]" in output
        assert "SNI: rsa.broker.local" in output
        assert "SNI: ecdsa.broker.local" in output
        assert "TLS Profile:" not in output
        assert "[LAUNCHER] [INFO]" in output
        assert "Stopping brokers" in output
        assert "All brokers stopped" in output
        assert ("Broker listening on" in output) is debug
        assert ("Broker listening on" in (tmp_path / "broker.log").read_text(encoding="utf-8")) is debug
        assert _processes_with(marker) == []
    finally:
        if process.poll() is None:
            process.kill()
        _kill_marked(marker)
