# Copyright 2026 Avnet, Inc.
# SPDX-License-Identifier: Apache-2.0
"""CLI and worker-launch tests for repeated broker TLS profiles."""

import argparse
import importlib
import io
import logging
import os
from pathlib import Path
import signal
import subprocess
import sys

import pytest

from mqtts_demo_helper import launcher
from mqtts_demo_helper.cli import (
    add_tls_profile_argument,
    tls_profile_from_args,
)
from mqtts_demo_helper.device import DeviceSimulator
from mqtts_demo_helper.pki import broker_certificate_files
from mqtts_demo_helper.profiles import parse_broker_profile
from mqtts_demo_helper.tls import TLSProfile
from mqtt_tls_bootstrap import configure_cli_tls_profile


@pytest.fixture(autouse=True)
def _no_job_object(monkeypatch):
    """These tests use fake Popen objects, which have no process handle to assign to a job."""

    class NoJob:
        def assign(self, process):
            pass

        def terminate(self):
            pass

        def close(self):
            pass

    monkeypatch.setattr(launcher, "_ProcessTreeJob", NoJob)


def _set_cli_args(monkeypatch, tmp_path, *arguments):
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "mqtts-demo-broker",
            "--client-ca",
            str(tmp_path / "client-ca"),
            *arguments,
        ],
    )
    return importlib.import_module("mqtts_demo_broker")


@pytest.mark.parametrize(
    ("profile_spec", "expected_profile", "expected_version", "expected_port"),
    [
        ("RSA", "rsa", "1.2", 8883),
        ("RSA-2048", "rsa", "1.2", 8883),
        ("RSA:8883", "rsa", "1.2", 8883),
        ("RSA:TLS1.3", "rsa", "1.3", 8883),
        ("RSA:TLS1.2", "rsa", "1.2", 8883),
        ("RSA:TLS1.2:18883", "rsa", "1.2", 18883),
        ("RSA-4096:TLS1.2:18883", "rsa", "1.2", 18883),
        ("ECDSA", "ecdsa", "1.2", 8883),
        ("ECDSA-secp256r1", "ecdsa", "1.2", 8883),
        ("ECDSA:TLS1.2", "ecdsa", "1.2", 8883),
        ("ECDSA:TLS1.3", "ecdsa", "1.3", 8883),
        ("ECDSA:8883", "ecdsa", "1.2", 8883),
        ("ML-DSA", "pqc", "1.3", 8883),
        ("ML-DSA-87", "pqc", "1.3", 8883),
        ("ML-DSA:28883", "pqc", "1.3", 28883),
        ("ml-dsa-87:TLS1.3:28883", "pqc", "1.3", 28883),
        ("PQC", "pqc", "1.3", 8883),
    ],
)
def test_cli_parses_profile_version_and_default_port(
    monkeypatch,
    tmp_path,
    profile_spec,
    expected_profile,
    expected_version,
    expected_port,
):
    broker_cli = _set_cli_args(
        monkeypatch, tmp_path, "--tls-profile", profile_spec
    )

    spec = broker_cli.parse_args().tls_profile[0]

    assert spec.profile.value == expected_profile
    assert spec.tls_version == expected_version
    assert spec.port == expected_port


def test_cli_defaults_to_single_rsa_profile(monkeypatch, tmp_path):
    broker_cli = _set_cli_args(monkeypatch, tmp_path, "--tls-profile", "RSA")

    specs = broker_cli.parse_args().tls_profile

    assert len(specs) == 1
    assert (specs[0].profile.value, specs[0].tls_version, specs[0].port) == (
        "rsa", "1.2", 8883
    )


def test_cli_without_profile_selects_all_profiles_and_defaults(monkeypatch):
    monkeypatch.setattr(sys, "argv", ["mqtts-demo-broker"])
    broker_cli = importlib.import_module("mqtts_demo_broker")
    args = broker_cli.parse_args()

    assert args.client_ca == Path("client-ca")
    assert [
        (spec.profile, spec.port, spec.tls_version, spec.rsa_key_size, spec.ecdsa_curve)
        for spec in args.tls_profile
    ] == [
        (TLSProfile.RSA, 8883, "1.2", 2048, "secp256r1"),
        (TLSProfile.ECDSA, 18883, "1.2", 2048, "secp256r1"),
        (TLSProfile.PQC, 28883, "1.3", 2048, "secp256r1"),
    ]


@pytest.mark.parametrize(
    ("profile_specs", "expected_ports"),
    [
        (("RSA",), (8883,)),
        (("ECDSA",), (8883,)),
        (("PQC",), (8883,)),
        (("RSA", "ECDSA"), (8883, 18883)),
        (("RSA", "PQC"), (8883, 28883)),
        (("ECDSA", "PQC"), (8883, 28883)),
    ],
)
def test_default_ports_depend_on_selected_profiles(
    monkeypatch, tmp_path, profile_specs, expected_ports
):
    argv = []
    for spec in profile_specs:
        argv.extend(("--tls-profile", spec))
    broker_cli = _set_cli_args(monkeypatch, tmp_path, *argv)

    assert tuple(spec.port for spec in broker_cli.parse_args().tls_profile) == expected_ports


@pytest.mark.parametrize(
    ("value", "key_size", "curve", "tls_version", "port"),
    [
        ("RSA-4096:TLS1.2:18883", 4096, "secp256r1", "1.2", 18883),
        ("ECDSA-secp384r1:TLS1.2:18883", 2048, "secp384r1", "1.2", 18883),
    ],
)
def test_profile_spec_selects_per_instance_key_parameters(
    value, key_size, curve, tls_version, port
):
    spec = parse_broker_profile(value)

    assert spec.rsa_key_size == key_size
    assert spec.ecdsa_curve == curve
    assert spec.tls_version == tls_version
    assert spec.port == port


@pytest.mark.parametrize("profile_name", ["ML-DSA", "ML-DSA-87", "PQC"])
def test_device_cli_accepts_mldsa_profile_aliases(profile_name):
    parser = argparse.ArgumentParser()
    add_tls_profile_argument(parser)

    args = parser.parse_args(["--tls-profile", profile_name])

    assert tls_profile_from_args(args) is TLSProfile.PQC


@pytest.mark.parametrize("profile_name", ["ML-DSA", "ML-DSA-87"])
def test_tls_bootstrap_maps_mldsa_aliases_to_pqc_policy(
    monkeypatch, profile_name
):
    monkeypatch.setattr(
        sys, "argv", ["mqtts-demo-test-client", "--tls-profile", profile_name]
    )
    monkeypatch.delenv("MQTT_DEMO_TLS_PROFILE", raising=False)

    configure_cli_tls_profile()

    assert os.environ["MQTT_DEMO_TLS_PROFILE"] == "pqc"


def test_custom_profile_parameters_use_separate_identity_files(tmp_path):
    assert broker_certificate_files(tmp_path, "rsa").certificate != broker_certificate_files(
        tmp_path, "rsa", rsa_key_size=4096
    ).certificate
    assert broker_certificate_files(tmp_path, "ecdsa").certificate != broker_certificate_files(
        tmp_path, "ecdsa", ec_curve="secp384r1"
    ).certificate


@pytest.mark.parametrize(
    ("profile", "parameters", "directory"),
    [
        ("rsa", {"rsa_key_size": 4096}, "ca-broker-rsa-4096.crt"),
        ("ecdsa", {"ec_curve": "secp384r1"}, "ca-broker-ecdsa-secp384r1.crt"),
    ],
)
def test_device_selects_matching_custom_broker_ca(
    tmp_path, profile, parameters, directory
):
    device = DeviceSimulator(
        identity="device001",
        broker="localhost",
        broker_pki_dir=tmp_path,
        tls_profile=profile,
        **parameters,
    )

    assert device.broker_ca == tmp_path / directory


@pytest.mark.parametrize(
    "profile_spec",
    [
        "invalid",
        "rsa:TLS1.1",
        "rsa:1.2",
        "rsa:1.2:18883",
        "rsa:0",
        "rsa:65536",
        "rsa-1024",
        "rsa-2048:TLS1.2:1.3",
        "rsa-2048:TLS1.2:18883:extra",
        "ecdsa-secp521r1",
        "ml-dsa:TLS1.2",
        "pqc:1.2",
    ],
)
def test_cli_rejects_invalid_profile_specs(monkeypatch, tmp_path, profile_spec):
    broker_cli = _set_cli_args(
        monkeypatch, tmp_path, "--tls-profile", profile_spec
    )

    with pytest.raises(SystemExit) as exc_info:
        broker_cli.parse_args()

    assert exc_info.value.code == 2


@pytest.mark.parametrize(
    "profile_specs",
    [
        ("RSA:8883", "RSA:8883"),
    ],
)
def test_cli_rejects_duplicate_ports(monkeypatch, tmp_path, profile_specs):
    broker_cli = _set_cli_args(
        monkeypatch,
        tmp_path,
        "--tls-profile",
        profile_specs[0],
        "--tls-profile",
        profile_specs[1],
    )

    with pytest.raises(SystemExit) as exc_info:
        broker_cli.parse_args()

    assert exc_info.value.code == 2


@pytest.mark.parametrize(
    ("option", "value"), [("--port", "18883"), ("--host", "127.0.0.1")],
)
def test_cli_rejects_removed_bind_options(monkeypatch, tmp_path, option, value):
    broker_cli = _set_cli_args(monkeypatch, tmp_path, "--tls-profile", "RSA", option, value)

    with pytest.raises(SystemExit) as exc_info:
        broker_cli.parse_args()

    assert exc_info.value.code == 2


def test_all_profiles_option_is_not_available(monkeypatch, tmp_path, capsys):
    broker_cli = _set_cli_args(monkeypatch, tmp_path, "--all-profiles")

    with pytest.raises(SystemExit) as exc_info:
        broker_cli.parse_args()

    assert exc_info.value.code == 2
    assert "unrecognized arguments: --all-profiles" in capsys.readouterr().err


def test_single_profile_runs_in_process_with_selected_version(monkeypatch, tmp_path):
    broker_cli = _set_cli_args(
        monkeypatch, tmp_path, "--tls-profile", "RSA:TLS1.2"
    )
    captured = {}
    application = object()

    def create_application(**kwargs):
        captured.update(kwargs)
        return application

    monkeypatch.setattr(broker_cli, "BrokerApplication", create_application)
    monkeypatch.setattr(
        broker_cli,
        "_run",
        lambda value: captured.update(application=value),
    )
    monkeypatch.setattr(broker_cli.asyncio, "run", lambda _: None)
    monkeypatch.setattr(broker_cli, "configure_logging", lambda level: None)
    monkeypatch.setattr(
        broker_cli,
        "launch_brokers",
        lambda _: pytest.fail("single-profile CLI must not start worker processes"),
    )

    broker_cli.main()

    assert captured["application"] is application
    assert captured["tls_profile"].value == "rsa"
    assert captured["tls_version"] == "1.2"
    assert captured["port"] == 8883


@pytest.mark.parametrize(("option", "level"), [(None, logging.INFO), ("-D", logging.DEBUG), ("--debug", logging.DEBUG)])
def test_single_broker_debug_option_sets_level(monkeypatch, tmp_path, option, level):
    args = ["--tls-profile", "RSA"]
    if option:
        args.append(option)
    broker_cli = _set_cli_args(monkeypatch, tmp_path, *args)
    captured = {}
    monkeypatch.setattr(broker_cli, "configure_logging", lambda value: captured.update(level=value))
    monkeypatch.setattr(broker_cli, "BrokerApplication", lambda **kwargs: object())
    monkeypatch.setattr(broker_cli, "_run", lambda application: None)
    monkeypatch.setattr(broker_cli.asyncio, "run", lambda value: None)
    broker_cli.main()
    assert captured["level"] == level


class FakeProcess:
    def __init__(self, output: str, returncode: int | None = None) -> None:
        self.stdout = io.StringIO(output)
        self.returncode = returncode
        self.signals: list[int] = []
        self.waited = False

    def poll(self) -> int | None:
        return self.returncode

    def send_signal(self, signum: int) -> None:
        self.signals.append(signum)
        self.returncode = 0

    def wait(self, timeout: float | None = None) -> int:
        del timeout
        self.waited = True
        return self.returncode or 0


def _process_factory(returncodes: dict[str, int] | None = None):
    processes: dict[str, FakeProcess] = {}
    commands: dict[str, list[str]] = {}
    environments: dict[str, dict[str, str]] = {}

    def popen(command: list[str], **kwargs) -> FakeProcess:
        profile_spec = command[command.index("--tls-profile") + 1]
        profile = profile_spec.split(":", maxsplit=1)[0].split("-", maxsplit=1)[0].lower()
        port = profile_spec.rsplit(":", maxsplit=1)[-1]
        key = f"{profile}:{port}"
        commands[key] = command
        environments[key] = kwargs["env"]
        process = FakeProcess(
            f"{key} stdout line\n{key} stderr line\n",
            (returncodes or {}).get(key),
        )
        processes[key] = process
        assert kwargs["stdout"] == subprocess.PIPE
        assert kwargs["stderr"] == subprocess.STDOUT
        return process

    return popen, processes, commands, environments


def _interrupt_sleep(_: float) -> None:
    raise KeyboardInterrupt


def _fail_if_supervisor_keeps_running(_: float) -> None:
    raise RuntimeError("supervisor did not detect the failed worker")


@pytest.mark.parametrize("option", ["-D", "--debug"])
def test_launcher_passes_debug_to_every_worker(monkeypatch, tmp_path, option):
    broker_cli = _set_cli_args(
        monkeypatch, tmp_path, option,
        "--tls-profile", "RSA:8883", "--tls-profile", "ECDSA:18883",
    )
    monkeypatch.setattr(broker_cli, "configure_logging", lambda level: None)
    monkeypatch.setattr(broker_cli.signal, "signal", lambda *_: None)
    monkeypatch.setattr(launcher, "ensure_broker_pki_set", lambda *args, **kwargs: None)
    popen, _, commands, _ = _process_factory()
    monkeypatch.setattr(launcher.subprocess, "Popen", popen)
    monkeypatch.setattr(launcher.time, "sleep", _interrupt_sleep)
    broker_cli.main()
    assert len(commands) == 2
    assert all("--debug" in command for command in commands.values())


def test_default_launcher_starts_all_profiles_on_default_ports(
    monkeypatch, tmp_path
):
    broker_cli = _set_cli_args(monkeypatch, tmp_path)
    monkeypatch.setattr(broker_cli.signal, "signal", lambda *_: None)
    monkeypatch.setattr(launcher, "ensure_broker_pki_set", lambda *args, **kwargs: None)
    popen, processes, commands, _ = _process_factory()
    monkeypatch.setattr(launcher.subprocess, "Popen", popen)
    monkeypatch.setattr(launcher.time, "sleep", _interrupt_sleep)

    broker_cli.main()

    assert set(processes) == {"rsa:8883", "ecdsa:18883", "pqc:28883"}
    expected_specs = {
        "rsa:8883": "rsa-2048:TLS1.2:8883",
        "ecdsa:18883": "ecdsa-secp256r1:TLS1.2:18883",
        "pqc:28883": "pqc:TLS1.3:28883",
    }
    for key, spec in expected_specs.items():
        assert commands[key][commands[key].index("--tls-profile") + 1] == spec
        assert commands[key][commands[key].index("--client-ca") + 1] == str(
            tmp_path / "client-ca"
        )


def test_repeated_same_profile_starts_distinct_workers_and_merges_logs(
    monkeypatch, tmp_path, capsys
):
    broker_cli = _set_cli_args(
        monkeypatch,
        tmp_path,
        "--mode",
        "aws",
        "--tls-profile",
        "RSA:8883",
        "--tls-profile",
        "RSA:18883",
        "--log-file",
        str(tmp_path / "broker.log"),
    )
    monkeypatch.setattr(broker_cli.signal, "signal", lambda *_: None)
    monkeypatch.setattr(launcher, "ensure_broker_pki_set", lambda *args, **kwargs: None)
    popen, processes, commands, environments = _process_factory()
    monkeypatch.setattr(launcher.subprocess, "Popen", popen)
    monkeypatch.setattr(launcher.time, "sleep", _interrupt_sleep)

    broker_cli.main()

    expected_keys = ["rsa:8883", "rsa:18883"]
    assert list(processes) == expected_keys
    for key in expected_keys:
        command = commands[key]
        assert command[:4] == [sys.executable, "-u", "-m", "mqtts_demo_broker"]
        assert command[command.index("--mode") + 1] == "aws"
        assert command[command.index("--tls-profile") + 1] == f"rsa-2048:TLS1.2:{key.rsplit(':', 1)[1]}"
        assert "--identity-dir" not in command
        assert "--log-file" not in command
        assert "--debug" not in command
        assert environments[key]["MQTT_DEMO_TLS_PROFILE"] == "rsa"
        assert environments[key]["OPENSSL_CONF"] == str(
            launcher.OPENSSL_CLASSICAL_CONFIG
        )
        process = processes[key]
        assert process.waited
        assert process.signals == [
            signal.CTRL_BREAK_EVENT if os.name == "nt" else signal.SIGINT
        ]
        assert process.stdout.closed

    captured = capsys.readouterr()
    for key in expected_keys:
        label = f"[RSA-2048:TLS1.2:{key.rsplit(':', 1)[1]}]"
        assert f"{label} {key} stdout line" in captured.out
        assert f"{label} {key} stderr line" in captured.out
    assert "[LAUNCHER]" in captured.out
    assert "[INFO]" in captured.out
    assert "Stopping brokers" in captured.out
    assert (tmp_path / "broker.log").read_text(encoding="utf-8") == captured.out


def test_worker_failure_is_reported_and_other_workers_are_stopped(
    monkeypatch, tmp_path, capsys
):
    broker_cli = _set_cli_args(
        monkeypatch,
        tmp_path,
        "--tls-profile",
        "RSA:8883",
        "--tls-profile",
        "RSA:18883",
        "--log-file",
        str(tmp_path / "broker.log"),
    )
    monkeypatch.setattr(broker_cli.signal, "signal", lambda *_: None)
    monkeypatch.setattr(launcher, "ensure_broker_pki_set", lambda *args, **kwargs: None)
    popen, processes, _, _ = _process_factory({"rsa:8883": 9})
    monkeypatch.setattr(launcher.subprocess, "Popen", popen)
    monkeypatch.setattr(launcher.time, "sleep", _fail_if_supervisor_keeps_running)

    with pytest.raises(SystemExit) as exc_info:
        broker_cli.main()

    assert exc_info.value.code != 0
    assert processes["rsa:8883"].signals == []
    assert processes["rsa:18883"].signals == [
        signal.CTRL_BREAK_EVENT if os.name == "nt" else signal.SIGINT
    ]
    assert processes["rsa:18883"].waited
    failure = "RSA:8883 broker exited unexpectedly (code 9)"
    assert failure in capsys.readouterr().out
    assert failure in (tmp_path / "broker.log").read_text(encoding="utf-8")


def test_failure_scenario_is_bounded_if_workers_never_exit(monkeypatch, tmp_path):
    broker_cli = _set_cli_args(
        monkeypatch, tmp_path,
        "--tls-profile", "RSA:8883",
        "--tls-profile", "ECDSA:18883",
    )
    monkeypatch.setattr(broker_cli.signal, "signal", lambda *_: None)
    popen, processes, _, _ = _process_factory()
    monkeypatch.setattr(launcher.subprocess, "Popen", popen)
    monkeypatch.setattr(launcher.time, "sleep", _fail_if_supervisor_keeps_running)

    with pytest.raises(SystemExit, match="supervisor did not detect the failed worker"):
        broker_cli.main()

    assert set(processes) == {"rsa:8883", "ecdsa:18883"}
    for process in processes.values():
        assert process.waited
        assert process.signals == [
            signal.CTRL_BREAK_EVENT if os.name == "nt" else signal.SIGINT
        ]


def test_different_profile_workers_receive_common_options_and_isolated_environments(
    monkeypatch, tmp_path
):
    broker_cli = _set_cli_args(
        monkeypatch, tmp_path,
        "--tls-profile", "RSA-3072:TLS1.2:8883",
        "--tls-profile", "ECDSA-secp384r1:18883",
        "--tls-profile", "PQC:28883",
        "--mode", "azure",
        "--echo-delay", "0.25",
        "--broker-pki", str(tmp_path / "identities"),
    )
    monkeypatch.setattr(broker_cli.signal, "signal", lambda *_: None)
    monkeypatch.setenv("OPENSSL_CONF", "inherited-invalid-configuration")
    monkeypatch.setenv("MQTT_DEMO_TLS_PROFILE", "inherited-invalid-profile")
    popen, processes, commands, environments = _process_factory()
    monkeypatch.setattr(launcher.subprocess, "Popen", popen)
    monkeypatch.setattr(launcher.time, "sleep", _interrupt_sleep)

    broker_cli.main()

    expected = {
        "rsa:8883": "rsa-3072:TLS1.2:8883",
        "ecdsa:18883": "ecdsa-secp384r1:TLS1.2:18883",
        "pqc:28883": "pqc:TLS1.3:28883",
    }
    assert set(processes) == set(expected)
    for key, spec in expected.items():
        profile = key.split(":")[0]
        command = commands[key]
        for option, value in {
            "--tls-profile": spec,
            "--mode": "azure",
            "--client-ca": str(tmp_path / "client-ca"),
            "--broker-pki": str(tmp_path / "identities"),
            "--echo-delay": "0.25",
        }.items():
            assert command[command.index(option) + 1] == value
        assert environments[key]["MQTT_DEMO_TLS_PROFILE"] == profile
        assert environments[key]["OPENSSL_CONF"] == str(
            launcher.OPENSSL_PQC_CONFIG
            if profile == "pqc"
            else launcher.OPENSSL_CLASSICAL_CONFIG
        )
        assert processes[key].waited


def test_worker_start_failure_stops_started_children(monkeypatch, tmp_path):
    broker_cli = _set_cli_args(
        monkeypatch, tmp_path,
        "--tls-profile", "RSA:8883",
        "--tls-profile", "ECDSA:18883",
    )
    monkeypatch.setattr(broker_cli.signal, "signal", lambda *_: None)
    popen, processes, _, _ = _process_factory()

    def fail_second_start(command, **kwargs):
        if processes:
            raise OSError("worker spawn failed")
        return popen(command, **kwargs)

    monkeypatch.setattr(launcher.subprocess, "Popen", fail_second_start)

    with pytest.raises(SystemExit, match="worker spawn failed"):
        broker_cli.main()

    assert set(processes) == {"rsa:8883"}
    assert processes["rsa:8883"].signals == [
        signal.CTRL_BREAK_EVENT if os.name == "nt" else signal.SIGINT
    ]
    assert processes["rsa:8883"].waited


def test_launcher_appends_to_existing_log(monkeypatch, tmp_path, capsys):
    log_path = tmp_path / "broker.log"
    log_path.write_text("previous output\n", encoding="utf-8")
    broker_cli = _set_cli_args(
        monkeypatch, tmp_path,
        "--tls-profile", "RSA:8883",
        "--tls-profile", "ECDSA:18883",
        "--log-file", str(log_path),
    )
    monkeypatch.setattr(broker_cli.signal, "signal", lambda *_: None)
    popen, _, _, _ = _process_factory()
    monkeypatch.setattr(launcher.subprocess, "Popen", popen)
    monkeypatch.setattr(launcher.time, "sleep", _interrupt_sleep)

    broker_cli.main()

    assert log_path.read_text(encoding="utf-8") == (
        "previous output\n" + capsys.readouterr().out
    )
