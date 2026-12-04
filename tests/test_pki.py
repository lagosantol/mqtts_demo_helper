# Copyright 2026 Avnet, Inc.
# SPDX-License-Identifier: Apache-2.0
"""Certificate generation and chain validation tests."""

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, mldsa, padding, rsa
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509.oid import NameOID
import pytest

from examples.create_device_certificate import create_device_credentials
from mqtts_demo_helper.pki import (
    CAKeyOptions,
    _create_ca,
    ensure_broker_pki,
    ensure_broker_pki_set,
    ensure_device_certificate,
    extract_identity,
    verify_certificate_chain,
)
from mqtts_demo_helper.tls import TLSProfile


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
        "ca-broker-rsa-2048.crt",
        "ca-broker-rsa-2048.key",
        "broker-rsa-2048.crt",
        "broker-rsa-2048.key",
    }
    ca = x509.load_pem_x509_certificate(files.ca_certificate.read_bytes())
    broker = x509.load_pem_x509_certificate(files.certificate.read_bytes())
    assert ca.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value == "MQTTS Demo Broker Root CA"
    assert broker.issuer == ca.subject
    assert ensure_broker_pki(files.ca_certificate.parent) == files


def test_device_pki_identity_and_chain(tmp_path):
    files = ensure_device_certificate(tmp_path / "device-pki", "device001")
    assert {path.name for path in files.ca_certificate.parent.iterdir()} == {
        "ca-client-rsa-2048.crt",
        "ca-client-rsa-2048.key",
        "client-device001-rsa-2048.crt",
        "client-device001-rsa-2048.key",
    }
    device = x509.load_pem_x509_certificate(files.certificate.read_bytes())
    ca = x509.load_pem_x509_certificate(files.ca_certificate.read_bytes())
    assert ca.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value == "MQTTS Demo Client Root CA"
    assert device.issuer == ca.subject
    assert device.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value == "device001"
    assert verify_certificate_chain(files.certificate, files.ca_certificate)
    ca.public_key().verify(
        device.signature,
        device.tbs_certificate_bytes,
        padding.PKCS1v15(),
        hashes.SHA256(),
    )
    assert extract_identity(device) == "device001"


@pytest.mark.parametrize(
    ("algorithm", "options"),
    [
        ("rsa", CAKeyOptions(algorithm="rsa", rsa_key_size=2048)),
        ("ecdsa", CAKeyOptions(algorithm="ecdsa", ec_curve="secp256r1")),
        ("ml-dsa-87", CAKeyOptions(algorithm="ml-dsa-87")),
    ],
)
@pytest.mark.parametrize("kind", ["broker", "device"])
def test_ca_subjects_and_existing_ca_reuse(tmp_path, algorithm, options, kind):
    root = tmp_path / "new"
    legacy = tmp_path / "legacy"
    if kind == "broker":
        create = lambda path: ensure_broker_pki(path, options, algorithm)
        expected = "MQTTS Demo Broker Root CA"
        previous = "Demo MQTT Broker Root CA"
    else:
        create = lambda path: ensure_device_certificate(path, "device001", options, algorithm)
        expected = "MQTTS Demo Client Root CA"
        previous = "Demo MQTT Device Root CA"

    files = create(root)
    ca = x509.load_pem_x509_certificate(files.ca_certificate.read_bytes())
    leaf = x509.load_pem_x509_certificate(files.certificate.read_bytes())
    assert ca.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value == expected
    assert ca.issuer == ca.subject
    assert leaf.issuer == ca.subject
    assert verify_certificate_chain(files.certificate, files.ca_certificate)

    _create_ca(legacy, previous, options, files.ca_certificate.stem)
    legacy_ca = legacy / files.ca_certificate.name
    before_ca = legacy_ca.read_bytes()
    before_key = (legacy / files.ca_key.name).read_bytes()
    legacy_files = create(legacy)
    assert legacy_ca.read_bytes() == before_ca
    assert legacy_files.ca_key.read_bytes() == before_key
    assert verify_certificate_chain(legacy_files.certificate, legacy_ca)
    assert create(legacy) == legacy_files


def test_device_profiles_and_identities_coexist_in_one_directory(tmp_path):
    root = tmp_path / "device-pki"
    first = ensure_device_certificate(
        root, "device001", CAKeyOptions(algorithm="rsa", rsa_key_size=4096),
        leaf_rsa_key_size=4096,
    )
    second = ensure_device_certificate(
        root, "device002", CAKeyOptions(algorithm="rsa", rsa_key_size=4096),
        leaf_rsa_key_size=4096,
    )
    ec_files = ensure_device_certificate(
        root, "device001", CAKeyOptions(algorithm="ecdsa", ec_curve="secp256r1"),
        "ecdsa",
    )
    ml_files = ensure_device_certificate(
        root, "device001", CAKeyOptions(algorithm="ml-dsa-87"), "ml-dsa-87"
    )
    assert first.ca_certificate == second.ca_certificate
    assert first.certificate.name == "client-device001-rsa-4096.crt"
    assert second.key.name == "client-device002-rsa-4096.key"
    assert ec_files.certificate.name == "client-device001-ecdsa-secp256r1.crt"
    assert ml_files.certificate.name == "client-device001-ml-dsa-87.crt"
    assert {files.ca_certificate.name for files in (first, ec_files, ml_files)} == {
        "ca-client-rsa-4096.crt", "ca-client-ecdsa-secp256r1.crt",
        "ca-client-ml-dsa-87.crt",
    }
    assert all(verify_certificate_chain(files.certificate, files.ca_certificate)
               for files in (first, second, ec_files, ml_files))
    before = {path.name: path.read_bytes() for path in root.iterdir()}
    assert ensure_device_certificate(
        root, "device001", CAKeyOptions(algorithm="rsa", rsa_key_size=4096),
        leaf_rsa_key_size=4096,
    ) == first
    assert {path.name: path.read_bytes() for path in root.iterdir()} == before


def test_missing_device_ca_does_not_replace_other_identity_ca(tmp_path):
    first = ensure_device_certificate(tmp_path, "device001")
    first.ca_certificate.unlink()
    first.ca_key.unlink()
    with pytest.raises(FileNotFoundError, match="Device CA files are missing"):
        ensure_device_certificate(tmp_path, "device002")
    assert not first.ca_certificate.exists()
    assert not first.ca_key.exists()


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
    assert {path.name for path in (tmp_path / "broker").iterdir()} == {
        f"{prefix}broker-{algorithm}.{extension}"
        for algorithm in ("rsa-2048", "ecdsa-secp256r1", "ml-dsa-87")
        for prefix in ("", "ca-")
        for extension in ("crt", "key")
    }


def test_broker_pki_multiple_key_parameters_coexist_and_are_reused(tmp_path):
    root = tmp_path / "broker"
    first = ensure_broker_pki_set(root, profiles=(TLSProfile.RSA, TLSProfile.ECDSA))
    second = ensure_broker_pki_set(
        root, rsa_key_size=4096, ec_curve="secp384r1",
        profiles=(TLSProfile.RSA, TLSProfile.ECDSA),
    )
    assert second[TLSProfile.RSA].certificate.name == "broker-rsa-4096.crt"
    assert second[TLSProfile.ECDSA].ca_certificate.name == "ca-broker-ecdsa-secp384r1.crt"
    assert all(path.is_file() for path in root.iterdir())
    originals = {path.name: path.read_bytes() for path in root.iterdir()}
    assert ensure_broker_pki_set(root, profiles=(TLSProfile.RSA, TLSProfile.ECDSA)) == first
    assert ensure_broker_pki_set(
        root, rsa_key_size=4096, ec_curve="secp384r1",
        profiles=(TLSProfile.RSA, TLSProfile.ECDSA),
    ) == second
    assert {path.name: path.read_bytes() for path in root.iterdir()} == originals


def test_broker_pki_refuses_missing_ca_for_existing_identity(tmp_path):
    files = ensure_broker_pki(tmp_path)
    files.ca_certificate.unlink()
    files.ca_key.unlink()
    with pytest.raises(FileNotFoundError, match="CA files are missing"):
        ensure_broker_pki(tmp_path)
    assert not files.ca_certificate.exists()
    assert not files.ca_key.exists()


def test_broker_pki_rejects_ca_from_different_identity(tmp_path):
    first = ensure_broker_pki_set(tmp_path / "first", profiles=(TLSProfile.RSA,))[TLSProfile.RSA]
    second = ensure_broker_pki_set(
        tmp_path / "second", profiles=(TLSProfile.RSA,)
    )[TLSProfile.RSA]
    first.certificate.write_bytes(second.certificate.read_bytes())
    first.key.write_bytes(second.key.read_bytes())
    with pytest.raises(ValueError, match="not valid for"):
        ensure_broker_pki_set(tmp_path / "first", profiles=(TLSProfile.RSA,))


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


def test_example_helper_creates_credentials_without_installing_ca(tmp_path, monkeypatch):
    device_pki = tmp_path / "device-pki"
    client_ca = tmp_path / "client-ca"
    client_ca.mkdir()
    existing = client_ca / "existing.crt"
    existing.write_bytes(b"existing trust data")
    monkeypatch.chdir(tmp_path)

    files = create_device_credentials("device001", device_pki)

    assert files.ca_certificate.is_file()
    assert {path.name: path.read_bytes() for path in client_ca.iterdir()} == {
        "existing.crt": b"existing trust data",
    }
    assert (device_pki / "client-device001-rsa-2048.crt").is_file()
    assert (device_pki / "client-device001-rsa-2048.key").is_file()
