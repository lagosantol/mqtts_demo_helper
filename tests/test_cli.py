# Copyright 2026 Avnet, Inc.
# SPDX-License-Identifier: Apache-2.0
"""Tests for CA selection through the broker and device command lines."""

import subprocess
import sys
import asyncio
import threading
import shutil
import logging

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, mldsa, rsa
import pytest


def test_broker_cli_creates_selected_ec_ca(tmp_path, monkeypatch):
    import mqtts_demo_broker

    pki = tmp_path / "broker"
    monkeypatch.setattr(
        sys, "argv",
        [
            "mqtts_demo_broker", "--client-ca", str(tmp_path / "trust"),
            "--broker-pki", str(pki), "--tls-profile", "ecdsa-secp384r1",
        ],
    )
    monkeypatch.setattr(mqtts_demo_broker, "_run", lambda application: application.prepare())
    monkeypatch.setattr(mqtts_demo_broker.asyncio, "run", lambda _: None)
    mqtts_demo_broker.main()
    public_key = x509.load_pem_x509_certificate(
        (pki / "ca-broker-ecdsa-secp384r1.crt").read_bytes()
    ).public_key()
    assert isinstance(public_key, ec.EllipticCurvePublicKey)
    assert public_key.curve.name == "secp384r1"


def test_device_certificate_cli_selects_and_reuses_ec_ca(tmp_path):
    device_pki = tmp_path / "device"
    command = [
        sys.executable, "-m", "examples.create_device_certificate",
        "--identity", "device001", "--device-pki", str(device_pki),
    ]
    first = subprocess.run(
        [*command, "--ca-key-type", "ecdsa", "--ca-curve", "secp384r1"],
        capture_output=True, text=True, check=False,
    )
    assert first.returncode == 0, first.stderr
    ca = (device_pki / "ca-client-rsa-2048.crt").read_bytes()
    public_key = x509.load_pem_x509_certificate(ca).public_key()
    assert isinstance(public_key, ec.EllipticCurvePublicKey)
    assert public_key.curve.name == "secp384r1"
    assert not (tmp_path / "trust").exists()
    second = subprocess.run(
        [*command, "--ca-key-type", "ecdsa", "--ca-curve", "secp384r1"],
        capture_output=True, text=True, check=False,
    )
    assert second.returncode == 0, second.stderr
    assert (device_pki / "ca-client-rsa-2048.crt").read_bytes() == ca
    conflict = subprocess.run(
        [*command, "--ca-key-type", "rsa"], capture_output=True, text=True, check=False
    )
    assert conflict.returncode != 0
    assert "Existing CA key is not RSA" in conflict.stderr
    assert (device_pki / "ca-client-rsa-2048.crt").read_bytes() == ca


@pytest.mark.parametrize(
    ("profile", "expected_key_type"),
    [
        ("rsa", rsa.RSAPublicKey),
        ("ecdsa", ec.EllipticCurvePublicKey),
        ("pqc", mldsa.MLDSA87PublicKey),
    ],
)
def test_device_certificate_cli_creates_matching_ca_and_leaf(
    tmp_path, profile, expected_key_type
):
    device_pki = tmp_path / profile / "device-pki"
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "examples.create_device_certificate",
            "--identity",
            f"device-{profile}",
            "--device-pki",
            str(device_pki),
            "--tls-profile",
            profile,
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    suffix = {"rsa": "rsa-2048", "ecdsa": "ecdsa-secp256r1", "pqc": "ml-dsa-87"}[profile]
    ca = x509.load_pem_x509_certificate((device_pki / f"ca-client-{suffix}.crt").read_bytes())
    leaf = x509.load_pem_x509_certificate(
        (device_pki / f"client-device-{profile}-{suffix}.crt").read_bytes()
    )
    assert isinstance(ca.public_key(), expected_key_type)
    assert isinstance(leaf.public_key(), expected_key_type)
    assert not (tmp_path / profile / "client-ca").exists()


@pytest.mark.parametrize("profile", ["RSA-3072", "ECDSA-secp384r1"])
def test_device_certificate_cli_uses_profile_key_parameters(tmp_path, profile):
    pki = tmp_path / "device"
    result = subprocess.run(
        [
            sys.executable, "-m", "examples.create_device_certificate",
            "--identity", "device001", "--device-pki", str(pki),
            "--tls-profile", profile,
        ],
        capture_output=True, text=True, check=False,
    )
    assert result.returncode == 0, result.stderr
    suffix = "rsa-3072" if profile == "RSA-3072" else "ecdsa-secp384r1"
    for certificate in (f"ca-client-{suffix}.crt", f"client-device001-{suffix}.crt"):
        key = x509.load_pem_x509_certificate((pki / certificate).read_bytes()).public_key()
        if profile == "RSA-3072":
            assert isinstance(key, rsa.RSAPublicKey)
            assert key.key_size == 3072
        else:
            assert isinstance(key, ec.EllipticCurvePublicKey)
            assert key.curve.name == "secp384r1"


def test_device_certificate_cli_shares_folder_across_profiles_and_identities(tmp_path):
    pki = tmp_path / "device"
    for identity, profile in [
        ("device001", "RSA-2048"),
        ("device002", "RSA-2048"),
        ("device001", "ECDSA-secp256r1"),
        ("device001", "ML-DSA-87"),
    ]:
        result = subprocess.run(
            [
                sys.executable, "-m", "examples.create_device_certificate",
                "--identity", identity, "--device-pki", str(pki),
                "--tls-profile", profile,
            ],
            capture_output=True, text=True, check=False,
        )
        assert result.returncode == 0, result.stderr
    assert {path.name for path in pki.iterdir()} == {
        f"ca-client-{profile}.{extension}"
        for profile in ("rsa-2048", "ecdsa-secp256r1", "ml-dsa-87")
        for extension in ("crt", "key")
    } | {
        f"client-{identity}-{profile}.{extension}"
        for identity, profile in (
            ("device001", "rsa-2048"), ("device002", "rsa-2048"),
            ("device001", "ecdsa-secp256r1"), ("device001", "ml-dsa-87"),
        )
        for extension in ("crt", "key")
    }
    assert not (tmp_path / "trust").exists()


def test_device_certificate_cli_creates_multiple_profiles_in_one_invocation(tmp_path):
    pki = tmp_path / "device"
    command = [
        sys.executable, "-m", "examples.create_device_certificate",
        "--identity", "device-001", "--device-pki", str(pki),
        "--tls-profile", "RSA-2048", "--tls-profile", "RSA-3072",
        "--tls-profile", "ECDSA-secp384r1", "--tls-profile", "ML-DSA",
    ]
    result = subprocess.run(command, capture_output=True, text=True, check=False)
    assert result.returncode == 0, result.stderr
    expected = {
        "rsa-2048": (rsa.RSAPublicKey, 2048),
        "rsa-3072": (rsa.RSAPublicKey, 3072),
        "ecdsa-secp384r1": (ec.EllipticCurvePublicKey, "secp384r1"),
        "ml-dsa-87": (mldsa.MLDSA87PublicKey, None),
    }
    for suffix, (key_type, parameter) in expected.items():
        ca_path = pki / f"ca-client-{suffix}.crt"
        certificate_path = pki / f"client-device-001-{suffix}.crt"
        for path in (ca_path, certificate_path):
            key = x509.load_pem_x509_certificate(path.read_bytes()).public_key()
            assert isinstance(key, key_type)
            if isinstance(key, rsa.RSAPublicKey):
                assert key.key_size == parameter
            elif isinstance(key, ec.EllipticCurvePublicKey):
                assert key.curve.name == parameter
        assert (pki / f"ca-client-{suffix}.key").is_file()
        assert (pki / f"client-device-001-{suffix}.key").is_file()
    before = {path.name: path.read_bytes() for path in pki.iterdir()}
    repeat = subprocess.run(command, capture_output=True, text=True, check=False)
    assert repeat.returncode == 0, repeat.stderr
    assert {path.name: path.read_bytes() for path in pki.iterdir()} == before
    assert not (tmp_path / "client-ca").exists()


def test_device_certificate_cli_rejects_invalid_profile_before_creation(tmp_path):
    pki = tmp_path / "device"
    result = subprocess.run(
        [
            sys.executable, "-m", "examples.create_device_certificate",
            "--identity", "device001", "--device-pki", str(pki),
            "--tls-profile", "RSA", "--tls-profile", "ECDSA:18883",
        ],
        capture_output=True, text=True, check=False,
    )
    assert result.returncode != 0
    assert "Device profiles cannot include TLS version or port" in result.stderr
    assert not pki.exists()


def test_device_certificate_cli_applies_ca_override_to_all_profiles(tmp_path):
    pki = tmp_path / "device"
    result = subprocess.run(
        [
            sys.executable, "-m", "examples.create_device_certificate",
            "--identity", "device001", "--device-pki", str(pki),
            "--tls-profile", "RSA", "--tls-profile", "ECDSA",
            "--ca-key-type", "ecdsa", "--ca-curve", "secp384r1",
        ],
        capture_output=True, text=True, check=False,
    )
    assert result.returncode == 0, result.stderr
    for suffix in ("rsa-2048", "ecdsa-secp256r1"):
        key = x509.load_pem_x509_certificate(
            (pki / f"ca-client-{suffix}.crt").read_bytes()
        ).public_key()
        assert isinstance(key, ec.EllipticCurvePublicKey)
        assert key.curve.name == "secp384r1"


def test_device_certificate_cli_rejects_client_ca_option(tmp_path):
    result = subprocess.run(
        [
            sys.executable, "-m", "examples.create_device_certificate",
            "--identity", "device001", "--device-pki", str(tmp_path / "device"),
            "--client-ca", str(tmp_path / "trust"),
        ],
        capture_output=True, text=True, check=False,
    )
    assert result.returncode != 0
    assert "unrecognized arguments: --client-ca" in result.stderr
    assert not (tmp_path / "device").exists()
    assert not (tmp_path / "trust").exists()


@pytest.mark.parametrize(("option", "visible"), [(None, False), ("-D", True), ("--debug", True)])
def test_certificate_cli_debug_option_controls_output(tmp_path, option, visible):
    command = [
        sys.executable, "-m", "examples.create_device_certificate",
        "--identity", "device001", "--device-pki", str(tmp_path / "device"),
    ]
    if option:
        command.append(option)
    result = subprocess.run(command, capture_output=True, text=True, check=False)
    assert result.returncode == 0, result.stderr
    assert ("[DEBUG]" in result.stdout) is visible
    assert ("Created/reused certificate" in result.stdout) is visible


@pytest.mark.parametrize(("option", "level"), [(None, logging.INFO), ("-D", logging.DEBUG), ("--debug", logging.DEBUG)])
def test_simulator_cli_debug_configures_logging(monkeypatch, option, level):
    from examples import device_simulator

    captured = {}
    class FakeSimulator:
        def __init__(self, **kwargs): pass
        def prepare(self): pass
        def startup_information(self): return ""
        def run(self): pass
        def stop(self): pass

    args = ["mqtts-demo-test-client", "--identity", "device001", "--broker", "localhost"]
    if option:
        args.append(option)
    monkeypatch.setattr(sys, "argv", args)
    monkeypatch.setattr(device_simulator, "configure_logging", lambda value: captured.update(level=value))
    monkeypatch.setattr(device_simulator, "DeviceSimulator", FakeSimulator)
    device_simulator.main()
    assert captured["level"] == level


@pytest.mark.parametrize(
    ("profile", "key_size", "curve"),
    [("RSA-3072", 3072, "secp256r1"), ("ECDSA-secp384r1", 2048, "secp384r1")],
)
def test_simulator_cli_passes_profile_parameters(monkeypatch, profile, key_size, curve):
    from examples import device_simulator

    captured = {}

    class FakeSimulator:
        def __init__(self, **kwargs):
            captured.update(kwargs)

        def prepare(self): pass
        def startup_information(self): return ""
        def run(self): pass
        def stop(self): pass

    monkeypatch.setattr(sys, "argv", [
        "mqtts-demo-test-client", "--identity", "device001",
        "--broker", "localhost", "--tls-profile", profile,
    ])
    monkeypatch.setattr(device_simulator, "DeviceSimulator", FakeSimulator)
    device_simulator.main()
    assert captured["rsa_key_size"] == key_size
    assert captured["ec_curve"] == curve


@pytest.mark.parametrize(
    ("address", "host", "port"),
    [
        ("localhost", "localhost", 8883),
        ("example.com:18883", "example.com", 18883),
        ("127.0.0.1:8883", "127.0.0.1", 8883),
        ("[::1]", "::1", 8883),
        ("[::1]:28883", "::1", 28883),
        ("localhost:1", "localhost", 1),
        ("localhost:65535", "localhost", 65535),
    ],
)
def test_simulator_broker_address_is_passed_to_device(monkeypatch, address, host, port):
    from examples import device_simulator

    captured = {}

    class FakeSimulator:
        def __init__(self, **kwargs):
            captured.update(kwargs)

        def prepare(self): pass
        def startup_information(self): return ""
        def run(self): pass
        def stop(self): pass

    monkeypatch.setattr(sys, "argv", [
        "mqtts-demo-test-client", "--identity", "device001", "--broker", address,
    ])
    monkeypatch.setattr(device_simulator, "DeviceSimulator", FakeSimulator)
    device_simulator.main()
    assert captured["broker"] == host
    assert captured["port"] == port


@pytest.mark.parametrize(
    "address",
    ["", ":18883", "localhost:", "localhost:0", "localhost:65536",
     "localhost:-1", "localhost:abc", "::1", "[::1", "[bad]:8883",
     "[::1]extra", "localhost:8883:1", "http://localhost:8883"],
)
def test_simulator_rejects_invalid_broker_address(monkeypatch, address):
    from examples import device_simulator

    monkeypatch.setattr(sys, "argv", [
        "mqtts-demo-test-client", "--identity", "device001", "--broker", address,
    ])
    with pytest.raises(SystemExit) as exc_info:
        device_simulator.parse_args()
    assert exc_info.value.code == 2


@pytest.mark.parametrize(("option", "value"), [("--port", "18883"), ("--tls-version", "1.2")])
def test_simulator_rejects_separate_port_and_version(monkeypatch, option, value):
    from examples import device_simulator

    monkeypatch.setattr(sys, "argv", [
        "mqtts-demo-test-client", "--identity", "device001", "--broker", "localhost",
        option, value,
    ])
    with pytest.raises(SystemExit) as exc_info:
        device_simulator.parse_args()
    assert exc_info.value.code == 2


@pytest.mark.parametrize(("version", "profile", "algorithm"), [
    ("1.2", "RSA", "rsa"), ("1.3", "RSA:TLS1.3", "rsa"),
    ("1.2", "ECDSA", "ecdsa"), ("1.3", "ECDSA:TLS1.3", "ecdsa"),
])
@pytest.mark.asyncio
async def test_simulator_connects_to_broker_with_profile_port_and_version(
    monkeypatch, tmp_path, broker_factory, version, profile, algorithm
):
    from examples import device_simulator
    from examples.create_device_certificate import create_device_credentials

    device_pki = tmp_path / "device"
    files = create_device_credentials("device001", device_pki, tls_profile=algorithm)
    client_ca = tmp_path / "client-ca"
    broker, port = await broker_factory(client_ca=client_ca, tls_version=version, tls_profile=algorithm)
    shutil.copyfile(files.ca_certificate, client_ca / files.ca_certificate.name)
    captured = {}
    simulator_type = device_simulator.DeviceSimulator

    class CapturingSimulator(simulator_type):
        def __init__(self, **kwargs):
            super().__init__(**kwargs)
            captured["device"] = self

    monkeypatch.setattr(sys, "argv", [
        "mqtts-demo-test-client", "--identity", "device001",
        "--broker", "127.0.0.1", "--tls-profile", f"{profile}:{port}",
        "--device-pki", str(device_pki),
        "--broker-pki", str(broker.pki_dir),
    ])
    monkeypatch.setattr(device_simulator, "DeviceSimulator", CapturingSimulator)
    thread = threading.Thread(target=device_simulator.main)
    thread.start()
    try:
        deadline = asyncio.get_running_loop().time() + 10
        while "device" not in captured or not captured["device"]._connected.is_set():
            assert thread.is_alive()
            assert asyncio.get_running_loop().time() < deadline
            await asyncio.sleep(0.05)
        assert captured["device"].tls_version == version
        assert captured["device"].client._sock.version() == f"TLSv{version}"
    finally:
        if "device" in captured:
            captured["device"].stop()
        await asyncio.to_thread(thread.join, 10)
    assert not thread.is_alive()


@pytest.mark.parametrize(
    ("address", "profile", "port", "version"),
    [
        ("localhost", "RSA-4096:TLS1.2:18883", 18883, "1.2"),
        ("localhost", "ECDSA-secp384r1:28883", 28883, "1.2"),
        ("localhost", "ECDSA:TLS1.3:28883", 28883, "1.3"),
        ("localhost:18883", "RSA:18883", 18883, "1.2"),
        ("localhost:18883", "RSA", 18883, "1.2"),
        ("localhost:18883", "RSA:TLS1.3", 18883, "1.3"),
        ("localhost", "ML-DSA", 28883, "1.3"),
    ],
)
def test_simulator_profile_passes_version_and_port(monkeypatch, address, profile, port, version):
    from examples import device_simulator

    captured = {}

    class FakeSimulator:
        def __init__(self, **kwargs): captured.update(kwargs)
        def prepare(self): pass
        def startup_information(self): return ""
        def run(self): pass
        def stop(self): pass

    monkeypatch.setattr(sys, "argv", [
        "mqtts-demo-test-client", "--identity", "device001", "--broker", address,
        "--tls-profile", profile,
    ])
    monkeypatch.setattr(device_simulator, "DeviceSimulator", FakeSimulator)
    device_simulator.main()
    assert captured["port"] == port
    assert captured["tls_version"] == version


@pytest.mark.parametrize("profile", ["RSA:TLS1.2:18883", "ML-DSA:TLS1.2"])
def test_simulator_rejects_conflicting_port_or_invalid_profile(monkeypatch, profile):
    from examples import device_simulator

    monkeypatch.setattr(sys, "argv", [
        "mqtts-demo-test-client", "--identity", "device001", "--broker", "localhost:8883",
        "--tls-profile", profile,
    ])
    with pytest.raises(SystemExit) as exc_info:
        device_simulator.parse_args()
    assert exc_info.value.code == 2


@pytest.mark.parametrize(
    ("module", "required"),
    [
        ("mqtts_demo_broker", []),
        ("examples.create_device_certificate", ["--identity", "device001"]),
        ("examples.device_simulator", ["--identity", "device001", "--broker", "localhost"]),
    ],
)
@pytest.mark.parametrize("option", ["--rsa-key-size", "--ecdsa-curve"])
def test_removed_key_options_are_rejected(module, required, option):
    result = subprocess.run(
        [sys.executable, "-m", module, *required, option, "2048"],
        capture_output=True, text=True, check=False,
    )
    assert result.returncode != 0
    assert "unrecognized arguments" in result.stderr


def test_broker_cli_defaults_to_rsa_identity_and_port(tmp_path, monkeypatch):
    import mqtts_demo_broker

    pki = tmp_path / "broker"
    captured = {}
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "mqtts_demo_broker",
            "--client-ca",
            str(tmp_path / "trust"),
            "--broker-pki",
            str(pki),
            "--tls-profile",
            "RSA",
        ],
    )
    def prepare(application):
        captured["application"] = application
        application.prepare()

    monkeypatch.setattr(mqtts_demo_broker, "_run", prepare)
    monkeypatch.setattr(mqtts_demo_broker.asyncio, "run", lambda _: None)
    mqtts_demo_broker.main()
    assert (pki / "broker-rsa-2048.crt").exists()
    assert not (pki / "broker-ecdsa-secp256r1.crt").exists()
    assert not (pki / "broker-ml-dsa-87.crt").exists()
    assert captured["application"].port == 8883


def test_broker_cli_rejects_invalid_rsa_key_size(tmp_path):
    result = subprocess.run(
        [
            sys.executable, "-m", "mqtts_demo_broker",
            "--client-ca", str(tmp_path / "trust"),
            "--broker-pki", str(tmp_path / "broker"),
            "--tls-profile", "RSA-1024",
        ],
        capture_output=True, text=True, check=False,
    )
    assert result.returncode != 0
    assert "RSA key size" in result.stderr
    assert not (tmp_path / "broker").exists()
