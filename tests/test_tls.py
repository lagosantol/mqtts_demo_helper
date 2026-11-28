# Copyright 2026 Avnet, Inc.
# SPDX-License-Identifier: Apache-2.0
"""Mutual-TLS admission and client-certificate rejection tests."""

import asyncio
import ssl

import paho.mqtt.client as mqtt
import pytest
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, mldsa

from mqtt_demo.device import DeviceSimulator
from mqtt_demo.pki import CAKeyOptions, ensure_device_certificate
from mqtt_demo.tls import TLSProfile


@pytest.mark.asyncio
async def test_valid_certificate_connects(broker_factory, mqtt_client_factory):
    _, port = await broker_factory("generic")
    client = await asyncio.to_thread(mqtt_client_factory, "device001", port)
    await client.wait_connected()
    assert client.connected.is_set()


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


@pytest.mark.asyncio
async def test_pqc_profile_connects_with_tls13_and_ml_dsa_87(
    tmp_path, broker_factory, mqtt_client_factory
):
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


@pytest.mark.asyncio
async def test_default_broker_selects_each_identity_by_sni(
    tmp_path, broker_factory
):
    device_profiles = {
        TLSProfile.RSA: ensure_device_certificate(
            tmp_path / "device-rsa",
            "device-rsa",
            CAKeyOptions(algorithm="rsa", rsa_key_size=2048),
            "rsa",
            leaf_rsa_key_size=2048,
        ),
        TLSProfile.ECDSA: ensure_device_certificate(
            tmp_path / "device-ecdsa",
            "device-ecdsa",
            CAKeyOptions(algorithm="ecdsa", ec_curve="secp256r1"),
            "ecdsa",
            leaf_ec_curve="secp256r1",
        ),
        TLSProfile.PQC: ensure_device_certificate(
            tmp_path / "device-pqc",
            "device-pqc",
            CAKeyOptions(algorithm="ml-dsa-87"),
            "ml-dsa-87",
        ),
    }
    client_ca_dir = tmp_path / "client-ca"
    client_ca_dir.mkdir()
    for profile, files in device_profiles.items():
        (client_ca_dir / f"{profile.value}.crt").write_bytes(files.ca_certificate.read_bytes())

    broker, port = await broker_factory(
        client_ca=client_ca_dir,
        pki_dir=tmp_path / "broker-pki-all",
    )
    assert set(broker.certificate_files_by_profile) == {
        TLSProfile.RSA,
        TLSProfile.ECDSA,
        TLSProfile.PQC,
    }
    for profile, files in device_profiles.items():
        broker_files = broker.certificate_files_by_profile[profile]
        simulator = DeviceSimulator(
            identity=f"device-{profile.value}",
            broker="127.0.0.1",
            port=port,
            pki_dir=files.certificate.parent,
            broker_pki_dir=tmp_path / "broker-pki-all",
            tls_profile=profile,
        )
        simulator.prepare()
        assert simulator.broker_ca == broker_files.ca_certificate
        simulator.client = simulator._make_client()
        try:
            await asyncio.to_thread(simulator.client.connect, "127.0.0.1", port, 10)
            simulator.client.loop_start()
            assert await asyncio.to_thread(simulator._connected.wait, 5)
        finally:
            simulator.stop()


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
        cafile=str(temporary_pki.broker_pki / "rsa" / "broker-ca.crt"),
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
        await asyncio.to_thread(client.connect, "127.0.0.1", port, 5)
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
        cafile=str(temporary_pki.broker_pki / "rsa" / "broker-ca.crt"),
    )
    with pytest.raises(ssl.SSLError):
        context.load_cert_chain(str(valid.certificate), str(wrong.key))
