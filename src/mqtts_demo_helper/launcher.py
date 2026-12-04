# Copyright 2026 Avnet, Inc.
# SPDX-License-Identifier: Apache-2.0
"""Supervise independently configured TLS broker processes."""

import argparse
from contextlib import ExitStack
import logging
import os
from pathlib import Path
import queue
import signal
import subprocess
import sys
import threading
import time
from typing import TextIO

from mqtts_demo_helper.openssl_config import OPENSSL_CLASSICAL_CONFIG, OPENSSL_PQC_CONFIG
from mqtts_demo_helper.pki import ensure_broker_pki_set
from mqtts_demo_helper.profiles import format_tls_profile
from mqtts_demo_helper.tls import TLSProfile

SHUTDOWN_TIMEOUT = 10.0


class _ProcessTreeJob:
    """Windows job object that owns the broker process trees and kills them when closed.

    Every WinAPI failure is raised as OSError. Its handle is closed on partial
    construction failure and by close(); the kill-on-close flag also terminates any
    remaining members if the launcher itself dies.
    """

    def __init__(self) -> None:
        self._handle = None
        if os.name != "nt":
            raise OSError("Job objects are only available on Windows")
        import ctypes
        from ctypes import wintypes

        class BasicLimits(ctypes.Structure):
            _fields_ = [
                ("PerProcessUserTimeLimit", ctypes.c_int64), ("PerJobUserTimeLimit", ctypes.c_int64),
                ("LimitFlags", wintypes.DWORD), ("MinimumWorkingSetSize", ctypes.c_size_t),
                ("MaximumWorkingSetSize", ctypes.c_size_t), ("ActiveProcessLimit", wintypes.DWORD),
                ("Affinity", ctypes.c_size_t), ("PriorityClass", wintypes.DWORD),
                ("SchedulingClass", wintypes.DWORD),
            ]

        class ExtendedLimits(ctypes.Structure):
            _fields_ = [
                ("BasicLimitInformation", BasicLimits), ("IoInfo", ctypes.c_uint64 * 6),
                ("ProcessMemoryLimit", ctypes.c_size_t), ("JobMemoryLimit", ctypes.c_size_t),
                ("PeakProcessMemoryUsed", ctypes.c_size_t), ("PeakJobMemoryUsed", ctypes.c_size_t),
            ]

        self._ctypes = ctypes
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.CreateJobObjectW.restype = wintypes.HANDLE
        kernel32.CreateJobObjectW.argtypes = [wintypes.LPVOID, wintypes.LPCWSTR]
        kernel32.SetInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD]
        kernel32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
        kernel32.TerminateJobObject.argtypes = [wintypes.HANDLE, wintypes.UINT]
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        self._kernel32 = kernel32
        handle = kernel32.CreateJobObjectW(None, None)
        if not handle:
            raise ctypes.WinError(ctypes.get_last_error())
        self._handle = handle
        limits = ExtendedLimits()
        limits.BasicLimitInformation.LimitFlags = 0x2000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        if not kernel32.SetInformationJobObject(handle, 9, ctypes.byref(limits), ctypes.sizeof(limits)):
            error = ctypes.WinError(ctypes.get_last_error())
            self.close()
            raise error

    def _require_open(self) -> None:
        if self._handle is None:
            raise OSError("Job object is closed")

    def assign(self, process: subprocess.Popen[str]) -> None:
        self._require_open()
        process_handle = getattr(process, "_handle", None)
        if process_handle is None:
            raise OSError("Cannot access the process handle to assign it to the job")
        if not self._kernel32.AssignProcessToJobObject(self._handle, int(process_handle)):
            raise self._ctypes.WinError(self._ctypes.get_last_error())

    def terminate(self) -> None:
        self._require_open()
        if not self._kernel32.TerminateJobObject(self._handle, 1):
            raise self._ctypes.WinError(self._ctypes.get_last_error())

    def close(self) -> None:
        handle, self._handle = self._handle, None
        if handle is not None and not self._kernel32.CloseHandle(handle):
            raise self._ctypes.WinError(self._ctypes.get_last_error())


def _read_output(profile: str, stream: TextIO, output: queue.Queue[tuple[str, str]]) -> None:
    try:
        for line in stream:
            output.put((profile, line))
    finally:
        stream.close()


def _stop_children(children: dict[str, subprocess.Popen[str]], job: _ProcessTreeJob | None = None) -> None:
    for process in children.values():
        if process.poll() is not None:
            continue
        try:
            if os.name == "nt":
                process.send_signal(signal.CTRL_BREAK_EVENT)
            else:
                process.send_signal(signal.SIGINT)
        except ProcessLookupError:
            continue
        except OSError:
            if process.poll() is None:
                try:
                    process.terminate()
                except ProcessLookupError:
                    continue
    deadline = time.monotonic() + SHUTDOWN_TIMEOUT
    for process in children.values():
        try:
            process.wait(timeout=max(0.0, deadline - time.monotonic()))
        except subprocess.TimeoutExpired:
            process.kill()
            try:
                if job is not None:
                    job.terminate()
            finally:
                process.wait()


def _join_readers(readers: list[threading.Thread], job: _ProcessTreeJob | None) -> None:
    """Wait a bounded time for output readers, terminating the job if a descendant keeps a pipe open."""
    deadline = time.monotonic() + SHUTDOWN_TIMEOUT
    for reader in readers:
        reader.join(timeout=max(0.0, deadline - time.monotonic()))
    if job is not None and any(reader.is_alive() for reader in readers):
        job.terminate()
        deadline = time.monotonic() + SHUTDOWN_TIMEOUT
        for reader in readers:
            reader.join(timeout=max(0.0, deadline - time.monotonic()))
    if any(reader.is_alive() for reader in readers):
        raise RuntimeError("Broker output readers did not stop after shutdown")


def _defer_interrupts() -> tuple[dict[int, object], list[bool]]:
    """Record break/interrupt requests instead of raising mid-spawn, which could orphan a child."""
    pending = [False]

    def record(signum: int, frame: object) -> None:
        pending[0] = True

    names = ("SIGINT", "SIGBREAK") if os.name == "nt" else ("SIGINT",)
    previous: dict[int, object] = {}
    if threading.current_thread() is threading.main_thread():
        for name in names:
            number = getattr(signal, name)
            previous[number] = signal.signal(number, record)
    return previous, pending


def _spawn_children(
    args: argparse.Namespace,
    children: dict[str, subprocess.Popen[str]],
    readers: list[threading.Thread],
    output: queue.Queue[tuple[str, str]],
    job: _ProcessTreeJob | None = None,
) -> None:
    for spec in args.tls_profile:
        profile = spec.profile.value
        label = f"{profile}:{spec.port}"
        output_label = format_tls_profile(
            spec.profile, spec.rsa_key_size, spec.ecdsa_curve, spec.tls_version, spec.port
        )
        env = os.environ.copy()
        env["OPENSSL_CONF"] = str(OPENSSL_PQC_CONFIG if spec.profile is TLSProfile.PQC else OPENSSL_CLASSICAL_CONFIG)
        env["MQTT_DEMO_TLS_PROFILE"] = profile
        env["MQTT_DEMO_SUPERVISED"] = "1"
        env["PYTHONIOENCODING"] = "utf-8"
        command = [
            sys.executable, "-u", "-m", "mqtts_demo_broker",
            "--mode", args.mode, "--client-ca", str(args.client_ca),
            "--echo-delay", str(args.echo_delay),
            "--broker-pki", str(args.broker_pki),
            "--tls-profile",
            (
                f"{profile}-{spec.rsa_key_size}:TLS{spec.tls_version}:{spec.port}"
                if spec.profile is TLSProfile.RSA
                else f"{profile}-{spec.ecdsa_curve}:TLS{spec.tls_version}:{spec.port}"
                if spec.profile is TLSProfile.ECDSA
                else f"{profile}:TLS{spec.tls_version}:{spec.port}"
            ),
        ]
        if args.debug:
            command.append("--debug")
        process = subprocess.Popen(
            command, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, encoding="utf-8", errors="replace",
            creationflags=subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0,
            start_new_session=os.name != "nt",
        )
        children[label] = process
        if job is not None:
            job.assign(process)
        if process.stdout is None:
            raise RuntimeError(f"Unable to capture {label.upper()} broker output")
        reader = threading.Thread(
            target=_read_output,
            args=(output_label, process.stdout, output),
            daemon=True,
        )
        reader.start()
        readers.append(reader)


def launch_brokers(args: argparse.Namespace) -> None:
    """Run isolated brokers and merge their output until shutdown."""
    children: dict[str, subprocess.Popen[str]] = {}
    readers: list[threading.Thread] = []
    output: queue.Queue[tuple[str, str]] = queue.Queue()
    failure: str | None = None
    with ExitStack() as stack:
        job: _ProcessTreeJob | None = None
        if os.name == "nt":
            job = _ProcessTreeJob()
            stack.callback(job.close)
        log_file = stack.enter_context(args.log_file.open("a", encoding="utf-8")) if args.log_file else None
        formatter = logging.Formatter("[%(levelname)s] %(asctime)s %(message)s", "%Y-%m-%dT%H:%M:%S")

        def emit(profile: str, text: str, level: int = logging.INFO) -> None:
            if profile == "launcher":
                record = logging.LogRecord(__name__, level, __file__, 0, text, (), None)
                record.category = record.levelname
                text = formatter.format(record)
            line = f"[{profile.upper() if profile == 'launcher' else profile}] {text.rstrip()}"
            print(line, flush=True)
            if log_file is not None:
                print(line, file=log_file, flush=True)

        def drain() -> None:
            while True:
                try:
                    profile, text = output.get_nowait()
                except queue.Empty:
                    break
                emit(profile, text)

        try:
            emit("launcher", "Starting broker profiles")
            prepared_identities: set[tuple[TLSProfile, int, str]] = set()
            for spec in args.tls_profile:
                identity_key = (spec.profile, spec.rsa_key_size, spec.ecdsa_curve)
                if identity_key in prepared_identities:
                    continue
                prepared_identities.add(identity_key)
                ensure_broker_pki_set(
                    args.broker_pki,
                    spec.rsa_key_size,
                    spec.ecdsa_curve,
                    (spec.profile,),
                )
            emit("launcher", "Broker identities are ready")
            previous_handlers, interrupt_pending = _defer_interrupts()
            try:
                _spawn_children(args, children, readers, output, job)
            finally:
                for number, handler in previous_handlers.items():
                    signal.signal(number, handler)
            if interrupt_pending[0]:
                raise KeyboardInterrupt

            while True:
                drain()
                for profile, process in children.items():
                    code = process.poll()
                    if code is not None:
                        failure = f"{profile.upper()} broker exited unexpectedly (code {code})"
                        break
                if failure is not None:
                    break
                time.sleep(0.1)
        except KeyboardInterrupt:
            emit("launcher", "Stopping brokers")
        finally:
            _stop_children(children, job)
            _join_readers(readers, job)
            drain()
        if failure is not None:
            emit("launcher", failure, logging.ERROR)
            raise RuntimeError(failure)
        emit("launcher", "All brokers stopped")
