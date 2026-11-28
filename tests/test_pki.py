# Copyright 2026 Avnet, Inc.
# SPDX-License-Identifier: Apache-2.0
"""Certificate generation and chain validation tests."""

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, mldsa, padding, rsa
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509.oid import NameOID
import pytest

from examples.create_device_certificate import create_device_credentials
from mqtt_demo.pki import (
    CAKeyOptions,
    ensure_broker_pki,
    ensure_broker_pki_set,
    ensure_device_certificate,
    extract_identity,
    verify_certificate_chain,
)
from mqtt_demo.tls import TLSProfile


@pytest.mark.parametrize(
    ("options", "expected"),
    [
        (CAKeyOptions(rsa_key_size=2048), 2048),
        (CAKeyOptions(rsa_key_size=3072), 3072),
        (CAKeyOptions(rsa_key_size=4096), 4096),
        (CAKeyOptions(ec_curve="secp256r1"), "secp256r1"),
        (CAKeyOptions(ec_curve="secp384r1"), "secp384r1"),
    ],
)
@pytest.mark.parametrize("kind", ["broker", "device"])
def test_ca_key_selection_and_reuse(tmp_path, options, expected, kind):
    directory = tmp_path / kind
    if kind == "broker":
        files = ensure_broker_pki(directory, options)
        again = lambda: ensure_broker_pki(directory)
    else:
        files = ensure_device_certificate(directory, "device001", options)
        again = lambda: ensure_device_certificate(directory, "device002")
    original_ca = files.ca_certificate.read_bytes()
    original_key = files.ca_key.read_bytes()
    public_key = x509.load_pem_x509_certificate(original_ca).public_key()
    if isinstance(expected, int):
        assert isinstance(public_key, rsa.RSAPublicKey)
        assert public_key.key_size == expected
    else:
        assert isinstance(public_key, ec.EllipticCurvePublicKey)
        assert public_key.curve.name == expected
    assert verify_certificate_chain(files.certificate, files.ca_certificate)
    other = again()
    assert verify_certificate_chain(other.certificate, other.ca_certificate)
    assert files.ca_certificate.read_bytes() == original_ca
    assert files.ca_key.read_bytes() == original_key


@pytest.mark.parametrize(
    "kwargs",
    [
        {"algorithm": "invalid"},
        {"rsa_key_size": 1024},
        {"ec_curve": "secp521r1"},
        {"algorithm": "rsa", "ec_curve": "secp256r1"},
        {"algorithm": "ecdsa", "rsa_key_size": 2048},
        {"rsa_key_size": 2048, "ec_curve": "secp256r1"},
    ],
)
def test_invalid_ca_key_options(kwargs):
    with pytest.raises(ValueError):
        CAKeyOptions(**kwargs)


@pytest.mark.parametrize(
    "conflict",
    [
        CAKeyOptions(algorithm="rsa"),
        CAKeyOptions(ec_curve="secp256r1"),
    ],
)
def test_existing_ca_key_conflict_does_not_replace_material(tmp_path, conflict):
    directory = tmp_path / "device"
    files = ensure_device_certificate(directory, "device001", CAKeyOptions(ec_curve="secp384r1"))
    before = {path.name: path.read_bytes() for path in directory.iterdir()}
    with pytest.raises(ValueError, match="Existing CA"):
        ensure_device_certificate(directory, "device002", conflict)
    assert {path.name: path.read_bytes() for path in directory.iterdir()} == before
    assert files.ca_certificate.exists()


def test_existing_rsa_ca_key_size_conflict(tmp_path):
    files = ensure_broker_pki(tmp_path, CAKeyOptions(rsa_key_size=2048))
    before = {path.name: path.read_bytes() for path in tmp_path.iterdir()}
    with pytest.raises(ValueError, match="Existing CA RSA key size"):
        ensure_broker_pki(tmp_path, CAKeyOptions(rsa_key_size=3072))
    assert {path.name: path.read_bytes() for path in tmp_path.iterdir()} == before
    assert files.ca_certificate.exists()


def test_wrong_ca_signature_is_rejected(tmp_path):
    device = ensure_device_certificate(tmp_path / "first", "device001", CAKeyOptions(ec_curve="secp256r1"))
    other = ensure_device_certificate(tmp_path / "second", "device002", CAKeyOptions(ec_curve="secp256r1"))
    assert not verify_certificate_chain(device.certificate, other.ca_certificate)


def test_default_ca_key_options(tmp_path):
    broker = ensure_broker_pki(tmp_path / "rsa")
    public_key = x509.load_pem_x509_certificate(broker.ca_certificate.read_bytes()).public_key()
    assert isinstance(public_key, rsa.RSAPublicKey)
    assert public_key.key_size == 4096
    device = ensure_device_certificate(tmp_path / "ecdsa", "device001", CAKeyOptions(algorithm="ecdsa"))
    public_key = x509.load_pem_x509_certificate(device.ca_certificate.read_bytes()).public_key()
    assert isinstance(public_key, ec.EllipticCurvePublicKey)
    assert public_key.curve.name == "secp256r1"


def test_broker_pki_creation_and_persistence(tmp_path):
    files = ensure_broker_pki(tmp_path / "broker-pki")
    assert {path.name for path in files.ca_certificate.parent.iterdir()} == {
        "broker-ca.crt",
        "broker-ca.key",
        "broker.crt",
        "broker.key",
    }
    ca = x509.load_pem_x509_certificate(files.ca_certificate.read_bytes())
    broker = x509.load_pem_x509_certificate(files.certificate.read_bytes())
    assert ca.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value == "Demo MQTT Broker Root CA"
    assert broker.issuer == ca.subject
    assert ensure_broker_pki(files.ca_certificate.parent) == files


def test_device_pki_identity_and_chain(tmp_path):
    files = ensure_device_certificate(tmp_path / "device-pki", "device001")
    assert {path.name for path in files.ca_certificate.parent.iterdir()} == {
        "device-ca.crt",
        "device-ca.key",
        "device001.crt",
        "device001.key",
    }
    device = x509.load_pem_x509_certificate(files.certificate.read_bytes())
    ca = x509.load_pem_x509_certificate(files.ca_certificate.read_bytes())
    assert device.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value == "device001"
    assert verify_certificate_chain(files.certificate, files.ca_certificate)
    ca.public_key().verify(
        device.signature,
        device.tbs_certificate_bytes,
        padding.PKCS1v15(),
        hashes.SHA256(),
    )
    assert extract_identity(device) == "device001"


def test_pqc_leaf_certificate_uses_ml_dsa_87(tmp_path):
    files = ensure_device_certificate(
        tmp_path / "pqc-device-pki", "device001", leaf_key_algorithm="ml-dsa-87"
    )
    certificate = x509.load_pem_x509_certificate(files.certificate.read_bytes())
    private_key = serialization.load_pem_private_key(files.key.read_bytes(), password=None)
    assert isinstance(certificate.public_key(), mldsa.MLDSA87PublicKey)
    assert isinstance(private_key, mldsa.MLDSA87PrivateKey)
    assert verify_certificate_chain(files.certificate, files.ca_certificate)


def test_broker_pki_set_creates_all_three_identities(tmp_path):
    identities = ensure_broker_pki_set(tmp_path / "broker")
    assert set(identities) == {TLSProfile.RSA, TLSProfile.ECDSA, TLSProfile.PQC}
    expected_types = {
        TLSProfile.RSA: rsa.RSAPublicKey,
        TLSProfile.ECDSA: ec.EllipticCurvePublicKey,
        TLSProfile.PQC: mldsa.MLDSA87PublicKey,
    }
    for profile, files in identities.items():
        certificate = x509.load_pem_x509_certificate(files.certificate.read_bytes())
        assert isinstance(certificate.public_key(), expected_types[profile])
        assert verify_certificate_chain(files.certificate, files.ca_certificate)


def test_broker_pki_set_accepts_selected_rsa_size_and_ec_curve(tmp_path):
    identities = ensure_broker_pki_set(
        tmp_path / "custom-broker",
        rsa_key_size=3072,
        ec_curve="secp384r1",
    )
    rsa_certificate = x509.load_pem_x509_certificate(
        identities[TLSProfile.RSA].certificate.read_bytes()
    )
    ecdsa_certificate = x509.load_pem_x509_certificate(
        identities[TLSProfile.ECDSA].certificate.read_bytes()
    )
    assert isinstance(rsa_certificate.public_key(), rsa.RSAPublicKey)
    assert rsa_certificate.public_key().key_size == 3072
    assert isinstance(ecdsa_certificate.public_key(), ec.EllipticCurvePublicKey)
    assert ecdsa_certificate.public_key().curve.name == "secp384r1"


def test_example_helper_adds_device_ca_to_broker_trust_folder(tmp_path):
    device_pki = tmp_path / "device-pki"
    client_ca = tmp_path / "client-ca"

    files = create_device_credentials("device001", device_pki, client_ca)

    assert (client_ca / "device-root-ca-rsa.pem").read_bytes() == files.ca_certificate.read_bytes()
    assert (device_pki / "device001.crt").is_file()
    assert (device_pki / "device001.key").is_file()
