# Copyright 2026 Avnet, Inc.
# SPDX-License-Identifier: Apache-2.0
"""Tests for CA selection through the broker and device command lines."""

import subprocess
import sys

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, mldsa, rsa
import pytest


def test_broker_cli_creates_selected_ec_ca(tmp_path, monkeypatch):
    import demo_mqtt_broker

    pki = tmp_path / "broker"
    monkeypatch.setattr(
        sys, "argv",
        [
            "demo_mqtt_broker", "--client-ca", str(tmp_path / "trust"),
            "--broker-pki", str(pki), "--tls-profile", "ecdsa", "--ecdsa-curve", "secp384r1",
        ],
    )
    monkeypatch.setattr(demo_mqtt_broker, "_run", lambda application: application.prepare())
    monkeypatch.setattr(demo_mqtt_broker.asyncio, "run", lambda _: None)
    demo_mqtt_broker.main()
    public_key = x509.load_pem_x509_certificate(
        (pki / "ecdsa" / "broker-ca.crt").read_bytes()
    ).public_key()
    assert isinstance(public_key, ec.EllipticCurvePublicKey)
    assert public_key.curve.name == "secp384r1"


def test_device_certificate_cli_selects_and_reuses_ec_ca(tmp_path):
    device_pki = tmp_path / "device"
    client_ca = tmp_path / "trust"
    command = [
        sys.executable, "-m", "examples.create_device_certificate",
        "--identity", "device001", "--device-pki", str(device_pki),
        "--client-ca", str(client_ca),
    ]
    first = subprocess.run(
        [*command, "--ca-key-type", "ecdsa", "--ca-curve", "secp384r1"],
        capture_output=True, text=True, check=False,
    )
    assert first.returncode == 0, first.stderr
    ca = (device_pki / "device-ca.crt").read_bytes()
    public_key = x509.load_pem_x509_certificate(ca).public_key()
    assert isinstance(public_key, ec.EllipticCurvePublicKey)
    assert public_key.curve.name == "secp384r1"
    assert (client_ca / "device-root-ca-rsa.pem").read_bytes() == ca
    second = subprocess.run(
        [*command, "--ca-key-type", "ecdsa", "--ca-curve", "secp384r1"],
        capture_output=True, text=True, check=False,
    )
    assert second.returncode == 0, second.stderr
    assert (device_pki / "device-ca.crt").read_bytes() == ca
    conflict = subprocess.run(
        [*command, "--ca-key-type", "rsa"], capture_output=True, text=True, check=False
    )
    assert conflict.returncode != 0
    assert "Existing CA key is not RSA" in conflict.stderr
    assert (device_pki / "device-ca.crt").read_bytes() == ca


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
    client_ca = tmp_path / profile / "client-ca"
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "examples.create_device_certificate",
            "--identity",
            f"device-{profile}",
            "--device-pki",
            str(device_pki),
            "--client-ca",
            str(client_ca),
            "--tls-profile",
            profile,
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    ca = x509.load_pem_x509_certificate((device_pki / "device-ca.crt").read_bytes())
    leaf = x509.load_pem_x509_certificate(
        (device_pki / f"device-{profile}.crt").read_bytes()
    )
    assert isinstance(ca.public_key(), expected_key_type)
    assert isinstance(leaf.public_key(), expected_key_type)
    assert (
        client_ca / f"device-root-ca-{profile}.pem"
    ).read_bytes() == (device_pki / "device-ca.crt").read_bytes()


def test_broker_cli_defaults_to_rsa_identity_and_port(tmp_path, monkeypatch):
    import demo_mqtt_broker

    pki = tmp_path / "broker"
    captured = {}
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "demo_mqtt_broker",
            "--client-ca",
            str(tmp_path / "trust"),
            "--broker-pki",
            str(pki),
        ],
    )
    def prepare(application):
        captured["application"] = application
        application.prepare()

    monkeypatch.setattr(demo_mqtt_broker, "_run", prepare)
    monkeypatch.setattr(demo_mqtt_broker.asyncio, "run", lambda _: None)
    demo_mqtt_broker.main()
    assert (pki / "rsa" / "broker.crt").exists()
    assert not (pki / "ecdsa" / "broker.crt").exists()
    assert not (pki / "pqc" / "broker.crt").exists()
    assert captured["application"].port == 8883


def test_broker_cli_rejects_invalid_rsa_key_size(tmp_path):
    result = subprocess.run(
        [
            sys.executable, "-m", "demo_mqtt_broker",
            "--client-ca", str(tmp_path / "trust"),
            "--broker-pki", str(tmp_path / "broker"),
            "--rsa-key-size", "1024",
        ],
        capture_output=True, text=True, check=False,
    )
    assert result.returncode != 0
    assert "invalid choice" in result.stderr
    assert not (tmp_path / "broker").exists()
