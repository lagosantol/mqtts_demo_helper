# Copyright 2026 Avnet, Inc.
# SPDX-License-Identifier: Apache-2.0
"""Mutual-TLS admission and client-certificate rejection tests."""

import asyncio
import socket
import ssl
import threading

import paho.mqtt.client as mqtt
import pytest
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, mldsa

from mqtts_demo_helper.broker import BrokerApplication
from mqtts_demo_helper.device import DeviceSimulator
from mqtts_demo_helper.pki import (
    CAKeyOptions,
    ClientCAStore,
    create_client_ssl_context,
    ensure_device_certificate,
)
from mqtts_demo_helper.tls import validate_tls_policy


def test_classical_process_rejects_pqc_profile():
    with pytest.raises(RuntimeError, match="requires the pqc OpenSSL policy"):
        validate_tls_policy("pqc")


@pytest.mark.parametrize(
    ("profile", "size", "curve", "version", "expected"),
    [
        ("rsa", 3072, "secp256r1", "1.2", "RSA-3072:TLS1.2:18883"),
        ("ecdsa", 2048, "secp384r1", "1.3", "ECDSA-secp384r1:TLS1.3:18883"),
    ],
)
def test_broker_startup_displays_complete_tls_profile(
    tmp_path, profile, size, curve, version, expected
):
    broker = BrokerApplication(
        client_ca=tmp_path / "client-ca", pki_dir=tmp_path / "broker-pki",
        port=18883, tls_profile=profile, tls_version=version,
        rsa_key_size=size, ec_curve=curve,
    )
    broker.prepare()
    output = broker.startup_information()
    assert f"TLS Profile: {expected}" in output
    assert f"(SNI: {profile}.broker.local)" in output
    assert "Broker TLS profile:" not in output
    assert f"identity on {broker.host}:{broker.port}" not in output
    supervised = broker.startup_information(supervised=True)
    assert f"SNI: {profile}.broker.local" in supervised
    assert "TLS Profile:" not in supervised
    assert expected not in supervised
    for removed in (
        "\nPort:", "\nTLS version:", "Client CA Subject(s):", "Mutual TLS Enabled:",
        "  CA Subject:", "  Certificate Subject:", "  Public CA:",
    ):
        assert removed not in output


@pytest.mark.parametrize(
    ("profile", "tls_version", "expected_version"),
    [
        ("rsa", "1.2", ssl.TLSVersion.TLSv1_2),
        ("rsa", "1.3", ssl.TLSVersion.TLSv1_3),
        ("ecdsa", "1.2", ssl.TLSVersion.TLSv1_2),
        ("ecdsa", "1.3", ssl.TLSVersion.TLSv1_3),
    ],
)
def test_classical_tls_version_configures_server_and_client_contexts(
    profile, tls_version, expected_version, temporary_pki
):
    from mqtts_demo_helper import TLS_POLICY

    if TLS_POLICY != "classical":
        pytest.skip("Classical TLS context test requires the isolated classical OpenSSL policy")

    broker_profile_dir = temporary_pki.broker_pki
    name = "rsa-2048" if profile == "rsa" else "ecdsa-secp256r1"
    broker_certificate = broker_profile_dir / f"broker-{name}.crt"
    broker_key = broker_profile_dir / f"broker-{name}.key"
    server_context = ClientCAStore(temporary_pki.client_ca).create_server_ssl_context(
        broker_certificate,
        broker_key,
        profile,
        tls_version,
    )
    client_files = temporary_pki.device_files["device001"]
    client_context = create_client_ssl_context(
        client_files,
        broker_profile_dir / f"ca-broker-{name}.crt",
        profile,
        tls_version,
    )

    for context in (server_context, client_context):
        assert context.minimum_version is expected_version
        assert context.maximum_version is expected_version


def test_classical_client_defaults_to_tls12_through_tls13(temporary_pki):
    from mqtts_demo_helper import TLS_POLICY

    if TLS_POLICY != "classical":
        pytest.skip("Classical TLS context test requires the isolated classical OpenSSL policy")

    client_files = temporary_pki.device_files["device001"]
    context = create_client_ssl_context(
        client_files,
        temporary_pki.broker_pki / "ca-broker-rsa-2048.crt",
        "rsa",
    )

    assert context.minimum_version is ssl.TLSVersion.TLSv1_2
    assert context.maximum_version is ssl.TLSVersion.TLSv1_3


@pytest.mark.parametrize(
    ("tls_version", "expected_version"),
    [
        ("1.2", "TLSv1.2"),
        ("1.3", "TLSv1.3"),
    ],
)
def test_classical_client_default_negotiates_with_both_tls_versions(
    tls_version, expected_version, temporary_pki
):
    from mqtts_demo_helper import TLS_POLICY

    if TLS_POLICY != "classical":
        pytest.skip("Classical TLS context test requires the isolated classical OpenSSL policy")

    device_files = temporary_pki.device_files["device001"]
    broker_profile_dir = temporary_pki.broker_pki
    server_context = ClientCAStore(device_files.ca_certificate).create_server_ssl_context(
        broker_profile_dir / "broker-rsa-2048.crt",
        broker_profile_dir / "broker-rsa-2048.key",
        "rsa",
        tls_version,
    )
    client_context = create_client_ssl_context(
        device_files,
        broker_profile_dir / "ca-broker-rsa-2048.crt",
        "rsa",
    )
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    listener.settimeout(5)
    host, port = listener.getsockname()
    server_versions: list[str] = []
    server_handshake_complete = threading.Event()

    def accept_tls_connection() -> None:
        connection, _ = listener.accept()
        tls_socket = server_context.wrap_socket(connection, server_side=True)
        server_versions.append(tls_socket.version())
        server_handshake_complete.set()
        tls_socket.close()

    server_thread = threading.Thread(target=accept_tls_connection)
    server_thread.start()
    try:
        with socket.create_connection((host, port), timeout=5) as connection:
            with client_context.wrap_socket(connection, server_hostname="rsa.broker.local") as tls_socket:
                assert tls_socket.version() == expected_version
                assert server_handshake_complete.wait(timeout=5)
    finally:
        listener.close()
        server_thread.join(timeout=5)
    assert not server_thread.is_alive()
    assert server_versions == [expected_version]


@pytest.mark.pqc
def test_pqc_profile_rejects_tls12():
    from mqtts_demo_helper import TLS_POLICY

    if TLS_POLICY != "pqc":
        pytest.skip("PQC profile requires the isolated MLKEM768 OpenSSL policy")
    with pytest.raises(ValueError, match="requires TLS 1.3"):
        DeviceSimulator(
            identity="device001",
            broker="localhost",
            tls_profile="pqc",
            tls_version="1.2",
        )


@pytest.mark.pqc
def test_pqc_process_rejects_classical_profile():
    from mqtts_demo_helper import TLS_POLICY

    if TLS_POLICY != "pqc":
        pytest.skip("PQC profile requires the isolated MLKEM768 OpenSSL policy")
    with pytest.raises(RuntimeError, match="requires the classical OpenSSL policy"):
        validate_tls_policy("rsa")


@pytest.mark.asyncio
async def test_valid_certificate_connects(broker_factory, mqtt_client_factory):
    _, port = await broker_factory("generic")
    client = await asyncio.to_thread(mqtt_client_factory, "device001", port)
    await client.wait_connected()
    assert client.connected.is_set()
    assert client.client._sock.version() == "TLSv1.2"


@pytest.mark.asyncio
async def test_ec_signed_broker_and_client_connect(tmp_path, broker_factory, mqtt_client_factory):
    device = ensure_device_certificate(
        tmp_path / "device-pki",
        "device001",
        CAKeyOptions(algorithm="ecdsa", ec_curve="secp384r1"),
        "ecdsa",
        leaf_ec_curve="secp384r1",
    )
    broker, port = await broker_factory(
        client_ca=device.ca_certificate,
        pki_dir=tmp_path / "broker-pki",
        ec_curve="secp256r1",
        tls_profile="ecdsa",
    )
    assert broker.certificate_files is not None
    server_certificate = x509.load_pem_x509_certificate(
        broker.certificate_files.certificate.read_bytes()
    )
    assert isinstance(server_certificate.public_key(), ec.EllipticCurvePublicKey)
    client = await asyncio.to_thread(
        mqtt_client_factory,
        "device001",
        port,
        files=device,
        broker_ca=broker.certificate_files.ca_certificate,
        tls_server_name="ecdsa.broker.local",
    )
    await client.wait_connected()
    assert client.connected.is_set()
    assert client.client._sock.version() == "TLSv1.2"


@pytest.mark.asyncio
@pytest.mark.pqc
async def test_pqc_profile_connects_with_tls13_mlkem768_and_ml_dsa_87(
    tmp_path, broker_factory, mqtt_client_factory
):
    from mqtts_demo_helper import TLS_POLICY

    if TLS_POLICY != "pqc":
        pytest.skip("PQC integration requires the isolated MLKEM768 OpenSSL policy")
    if ssl.OPENSSL_VERSION_INFO < (3, 5, 0):
        pytest.skip("PQC profile integration requires OpenSSL 3.5 or newer")

    device = ensure_device_certificate(
        tmp_path / "device-pqc-pki", "device001", leaf_key_algorithm="ml-dsa-87"
    )
    broker, port = await broker_factory(
        client_ca=device.ca_certificate,
        pki_dir=tmp_path / "broker-pqc-pki",
        tls_profile="pqc",
    )
    assert f"ML-DSA-87:TLS1.3:{port}" in broker.startup_information()
    assert "SNI: pqc.broker.local" in broker.startup_information(supervised=True)
    assert "TLS Profile:" not in broker.startup_information(supervised=True)
    assert broker.certificate_files is not None
    broker_certificate = x509.load_pem_x509_certificate(
        broker.certificate_files.certificate.read_bytes()
    )
    device_certificate = x509.load_pem_x509_certificate(device.certificate.read_bytes())
    assert isinstance(broker_certificate.public_key(), mldsa.MLDSA87PublicKey)
    assert isinstance(device_certificate.public_key(), mldsa.MLDSA87PublicKey)

    client = await asyncio.to_thread(
        mqtt_client_factory,
        "device001",
        port,
        files=device,
        broker_ca=broker.certificate_files.ca_certificate,
        tls_server_name="pqc.broker.local",
    )
    await client.wait_connected()
    assert client.connected.is_set()
    assert isinstance(client.client._sock, ssl.SSLSocket)
    assert client.client._sock.version() == "TLSv1.3"


@pytest.mark.parametrize(
    ("profile", "port"),
    [("rsa", 8883), ("ecdsa", 8883)],
)
def test_classical_profile_default_ports(profile, port, tmp_path):
    broker = BrokerApplication(client_ca=tmp_path / "client-ca", tls_profile=profile)
    device = DeviceSimulator(identity="device001", broker="localhost", tls_profile=profile)
    assert broker.port == port
    assert device.port == port


@pytest.mark.pqc
def test_pqc_profile_default_port(tmp_path):
    from mqtts_demo_helper import TLS_POLICY

    if TLS_POLICY != "pqc":
        pytest.skip("PQC profile requires the isolated MLKEM768 OpenSSL policy")
    broker = BrokerApplication(client_ca=tmp_path / "client-ca", tls_profile="pqc")
    device = DeviceSimulator(identity="device001", broker="localhost", tls_profile="pqc")
    assert broker.port == 28883
    assert device.port == 28883


@pytest.mark.asyncio
async def test_broker_creates_missing_client_ca_folder(broker_factory, temporary_pki):
    client_ca = temporary_pki.root / "created-client-ca"
    assert not client_ca.exists()
    _, _ = await broker_factory("generic", client_ca=client_ca)
    assert client_ca.is_dir()


@pytest.mark.asyncio
async def test_rogue_ca_certificate_is_rejected(
    broker_factory,
    mqtt_client_factory,
    temporary_pki,
    caplog,
):
    import logging

    caplog.set_level(logging.INFO)
    _, port = await broker_factory("generic")
    try:
        client = await asyncio.to_thread(
            mqtt_client_factory,
            "rogue001",
            port,
            files=temporary_pki.rogue_files,
        )
    except (ssl.SSLError, OSError, TimeoutError, ConnectionError):
        return
    try:
        with pytest.raises((TimeoutError, ConnectionError)):
            await client.wait_connected(timeout=1)
    finally:
        client.close()
    assert not any("rogue001" in record.message for record in caplog.records)


@pytest.mark.asyncio
async def test_missing_client_certificate_is_rejected(
    broker_factory,
    temporary_pki,
):
    _, port = await broker_factory("generic")
    context = ssl.create_default_context(
        ssl.Purpose.SERVER_AUTH,
        cafile=str(temporary_pki.broker_pki / "ca-broker-rsa-2048.crt"),
    )
    client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id="missing-cert")
    client.tls_set_context(context)
    accepted = asyncio.Event()

    def on_connect(
        mqtt_client,
        userdata,
        flags,
        reason_code,
        properties=None,
    ):
        del mqtt_client, userdata, flags, properties
        if not reason_code.is_failure:
            accepted.set()
    client.on_connect = on_connect
    try:
                try:
                    await asyncio.to_thread(client.connect, "127.0.0.1", port, 5)
                except (OSError, ssl.SSLError, ConnectionError):
                    return
                client.loop_start()
                await asyncio.sleep(0.5)
                assert not accepted.is_set()
    finally:
        client.disconnect()
        client.loop_stop()


def test_wrong_private_key_is_rejected(temporary_pki):
    valid = temporary_pki.device_files["device001"]
    wrong = temporary_pki.device_files["device002"]
    context = ssl.create_default_context(
        ssl.Purpose.SERVER_AUTH,
        cafile=str(temporary_pki.broker_pki / "ca-broker-rsa-2048.crt"),
    )
    with pytest.raises(ssl.SSLError):
        context.load_cert_chain(str(valid.certificate), str(wrong.key))
