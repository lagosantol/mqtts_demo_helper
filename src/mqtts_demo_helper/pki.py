# Copyright 2026 Avnet, Inc.
# SPDX-License-Identifier: Apache-2.0
"""Local X.509 certificate generation and certificate metadata helpers."""

from __future__ import annotations

import ipaddress
import logging
import ssl
import threading
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, mldsa, padding, rsa
from cryptography.x509.oid import NameOID

from mqtts_demo_helper.logging_utils import log_category
from mqtts_demo_helper.models import CertificateIdentity
from mqtts_demo_helper.tls import BROKER_SNI_NAMES, TLSProfile, configure_tls_context
from mqtts_demo_helper.topics import validate_identity

LOGGER = logging.getLogger(__name__)

CAKey = rsa.RSAPrivateKey | ec.EllipticCurvePrivateKey | mldsa.MLDSA87PrivateKey
LeafKey = CAKey
LeafKeyAlgorithm = Literal["rsa", "ecdsa", "ml-dsa-87"]
RSA_KEY_SIZES = (2048, 3072, 4096)
EC_CURVES = {"secp256r1": ec.SECP256R1, "secp384r1": ec.SECP384R1}


@dataclass(frozen=True)
class CAKeyOptions:
    """Optional CA key selection; unspecified values retain existing keys."""

    algorithm: str | None = None
    rsa_key_size: int | None = None
    ec_curve: str | None = None

    def __post_init__(self) -> None:
        if self.algorithm not in (None, "rsa", "ecdsa", "ml-dsa-87"):
            raise ValueError("CA key algorithm must be rsa, ecdsa, or ml-dsa-87")
        if self.rsa_key_size is not None and self.rsa_key_size not in RSA_KEY_SIZES:
            raise ValueError("CA RSA key size must be 2048, 3072, or 4096")
        if self.ec_curve is not None and self.ec_curve not in EC_CURVES:
            raise ValueError("CA elliptic curve must be secp256r1 or secp384r1")
        if self.rsa_key_size is not None and self.ec_curve is not None:
            raise ValueError("Choose either an RSA key size or an elliptic curve, not both")
        if (self.algorithm == "rsa" and self.ec_curve is not None) or (
            self.algorithm == "ecdsa" and self.rsa_key_size is not None
        ):
            raise ValueError("CA key size or curve is incompatible with the selected algorithm")
        if self.algorithm == "ml-dsa-87" and (self.rsa_key_size is not None or self.ec_curve is not None):
            raise ValueError("ML-DSA-87 does not accept an RSA key size or elliptic curve")

    @property
    def selected_algorithm(self) -> str | None:
        if self.algorithm is not None:
            return self.algorithm
        if self.rsa_key_size is not None:
            return "rsa"
        if self.ec_curve is not None:
            return "ecdsa"
        return None

    def create_key(self) -> CAKey:
        if self.selected_algorithm == "ml-dsa-87":
            return mldsa.MLDSA87PrivateKey.generate()
        if self.selected_algorithm == "ecdsa":
            return ec.generate_private_key(EC_CURVES[self.ec_curve or "secp256r1"]())
        return rsa.generate_private_key(public_exponent=65537, key_size=self.rsa_key_size or 4096)

    def validate_existing(self, key: CAKey) -> None:
        if self.selected_algorithm == "rsa" and not isinstance(key, rsa.RSAPrivateKey):
            raise ValueError("Existing CA key is not RSA; use a different PKI directory")
        if self.selected_algorithm == "ecdsa" and not isinstance(key, ec.EllipticCurvePrivateKey):
            raise ValueError("Existing CA key is not ECDSA; use a different PKI directory")
        if self.selected_algorithm == "ml-dsa-87" and not isinstance(key, mldsa.MLDSA87PrivateKey):
            raise ValueError("Existing CA key is not ML-DSA-87; use a different PKI directory")
        if self.rsa_key_size is not None and isinstance(key, rsa.RSAPrivateKey) and key.key_size != self.rsa_key_size:
            raise ValueError("Existing CA RSA key size does not match the requested size; use a different PKI directory")
        if self.ec_curve is not None and isinstance(key, ec.EllipticCurvePrivateKey) and key.curve.name != self.ec_curve:
            raise ValueError("Existing CA curve does not match the requested curve; use a different PKI directory")


@dataclass(frozen=True)
class CertificateFiles:
    """Paths for a CA and one leaf certificate/key pair."""

    ca_certificate: Path
    ca_key: Path
    certificate: Path
    key: Path


class ClientCAStore:
    """Load PEM certificates from one file or a directory of client CAs."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self._lock = threading.Lock()

    def scan(self) -> tuple[x509.Certificate, ...]:
        """Read each file, accepting PEM certificates and concatenated chains."""
        if self.path.is_file():
            candidates = [self.path]
        elif self.path.is_dir():
            candidates = sorted(path for path in self.path.iterdir() if path.is_file())
        else:
            raise FileNotFoundError(f"Client CA path does not exist: {self.path}")

        certificates: list[x509.Certificate] = []
        for candidate in candidates:
            try:
                loaded = x509.load_pem_x509_certificates(candidate.read_bytes())
                if not loaded:
                    raise ValueError("file contains no PEM certificates")
                certificates.extend(loaded)
            except (OSError, ValueError) as exc:
                log_category(
                    LOGGER,
                    "ERROR",
                    "Ignoring unreadable client CA file %s: %s",
                    candidate,
                    exc,
                )
        return tuple(certificates)

    def create_server_ssl_context(
        self,
        certificate: Path,
        key: Path,
        tls_profile: TLSProfile | str = TLSProfile.DEFAULT,
        tls_version: str | None = None,
    ) -> ssl.SSLContext:
        """Build a fresh mTLS context using the certificates currently on disk."""
        with self._lock:
            certificates = self.scan()
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            configure_tls_context(context, tls_profile, tls_version)
            context.verify_mode = ssl.CERT_REQUIRED
            context.load_cert_chain(str(certificate), str(key))
            if certificates:
                pem_bundle = b"".join(
                    cert.public_bytes(serialization.Encoding.PEM) for cert in certificates
                )
                context.load_verify_locations(cadata=pem_bundle.decode("ascii"))
            return context

    def subjects(self) -> tuple[str, ...]:
        """Return the subjects of the certificates currently loaded from disk."""
        return tuple(certificate.subject.rfc4514_string() for certificate in self.scan())


def _name(common_name: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])


def _write_private_key(path: Path, key: LeafKey) -> None:
    private_format = (
        serialization.PrivateFormat.PKCS8
        if isinstance(key, mldsa.MLDSA87PrivateKey)
        else serialization.PrivateFormat.TraditionalOpenSSL
    )
    path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            private_format,
            serialization.NoEncryption(),
        )
    )
    try:
        path.chmod(0o600)
    except OSError:
        LOGGER.debug("Could not restrict permissions for %s", path)


def _new_rsa_key(bits: int) -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=bits)


def _validate_key_pair(certificate: x509.Certificate, key: LeafKey, path: Path) -> None:
    certificate_key = certificate.public_key()
    if certificate_key.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    ) != key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    ):
        raise ValueError(f"Private key does not match certificate at {path}")


def _create_ca(
    directory: Path, common_name: str, options: CAKeyOptions, filename: str,
    *, previous_common_name: str | None = None,
) -> tuple[Path, Path, x509.Certificate, CAKey]:
    directory.mkdir(parents=True, exist_ok=True)
    certificate_path = directory / f"{filename}.crt"
    key_path = directory / f"{filename}.key"
    if certificate_path.exists() and key_path.exists():
        certificate = x509.load_pem_x509_certificate(certificate_path.read_bytes())
        key = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
        if not isinstance(key, (rsa.RSAPrivateKey, ec.EllipticCurvePrivateKey, mldsa.MLDSA87PrivateKey)):
            raise ValueError(f"CA key at {key_path} is not RSA, ECDSA, or ML-DSA-87")
        _validate_key_pair(certificate, key, certificate_path)
        options.validate_existing(key)
        accepted_subjects = {_name(common_name)}
        if previous_common_name is not None:
            accepted_subjects.add(_name(previous_common_name))
        if certificate.subject not in accepted_subjects or certificate.issuer != certificate.subject:
            raise ValueError(f"CA certificate at {certificate_path} has an unexpected subject or issuer")
        try:
            if not certificate.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
                raise ValueError(f"CA certificate at {certificate_path} is not a CA")
        except x509.ExtensionNotFound as exc:
            raise ValueError(f"CA certificate at {certificate_path} has no CA constraints") from exc
        return certificate_path, key_path, certificate, key
    if certificate_path.exists() != key_path.exists():
        raise FileNotFoundError(f"Incomplete CA files in {directory}; remove or restore both CA files")

    key = options.create_key()
    now = datetime.now(timezone.utc)
    certificate_builder = (
        x509.CertificateBuilder()
        .subject_name(_name(common_name))
        .issuer_name(_name(common_name))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=None,
                decipher_only=None,
            ),
            critical=True,
        )
    )
    signature_hash = None if isinstance(key, mldsa.MLDSA87PrivateKey) else hashes.SHA256()
    certificate = certificate_builder.sign(key, signature_hash)
    _write_private_key(key_path, key)
    certificate_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    return certificate_path, key_path, certificate, key


def _create_leaf(
    certificate_path: Path,
    key_path: Path,
    identity: str,
    ca_certificate: x509.Certificate,
    ca_key: CAKey,
    server: bool,
    key_algorithm: LeafKeyAlgorithm,
    rsa_key_size: int = 2048,
    ec_curve: str = "secp256r1",
    server_name: str | None = None,
) -> tuple[x509.Certificate, LeafKey]:
    if certificate_path.exists() and key_path.exists():
        certificate = x509.load_pem_x509_certificate(certificate_path.read_bytes())
        key = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
        expected_key_type = {
            "rsa": rsa.RSAPrivateKey,
            "ecdsa": ec.EllipticCurvePrivateKey,
            "ml-dsa-87": mldsa.MLDSA87PrivateKey,
        }[key_algorithm]
        if not isinstance(key, expected_key_type):
            raise ValueError(
                f"Certificate key at {key_path} is not {key_algorithm}; use a different PKI directory"
            )
        if key_algorithm == "rsa" and isinstance(key, rsa.RSAPrivateKey) and key.key_size != rsa_key_size:
            raise ValueError(f"Certificate key at {key_path} does not match RSA size {rsa_key_size}")
        if key_algorithm == "ecdsa" and isinstance(key, ec.EllipticCurvePrivateKey) and key.curve.name != ec_curve:
            raise ValueError(f"Certificate key at {key_path} does not match curve {ec_curve}")
        _validate_key_pair(certificate, key, certificate_path)
        if certificate.subject != _name(identity) or certificate.issuer != ca_certificate.subject:
            raise ValueError(f"Certificate at {certificate_path} has an unexpected subject or issuer")
        if server and server_name is not None:
            try:
                dns_names = certificate.extensions.get_extension_for_class(
                    x509.SubjectAlternativeName
                ).value.get_values_for_type(x509.DNSName)
            except x509.ExtensionNotFound as exc:
                raise ValueError(
                    f"Certificate at {certificate_path} has no DNS subject alternative names"
                ) from exc
            if server_name not in dns_names:
                raise ValueError(
                    f"Certificate at {certificate_path} does not cover SNI name {server_name}; "
                    "use a new PKI directory"
                )
        return certificate, key
    if certificate_path.exists() != key_path.exists():
        raise FileNotFoundError(f"Incomplete certificate/key pair: {certificate_path} and {key_path}")

    key: LeafKey
    if key_algorithm == "rsa":
        key = _new_rsa_key(rsa_key_size)
    elif key_algorithm == "ecdsa":
        key = ec.generate_private_key(EC_CURVES[ec_curve]())
    else:
        key = mldsa.MLDSA87PrivateKey.generate()
    now = datetime.now(timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(_name(identity))
        .issuer_name(ca_certificate.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=1825))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_certificate.public_key()),
            critical=False,
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=key_algorithm == "rsa",
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=None,
                decipher_only=None,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage(
                [x509.oid.ExtendedKeyUsageOID.SERVER_AUTH if server else x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH]
            ),
            critical=False,
        )
    )
    if server:
        dns_names = [x509.DNSName("localhost")]
        if server_name is not None:
            dns_names.append(x509.DNSName(server_name))
        builder = builder.add_extension(
            x509.SubjectAlternativeName(
                [*dns_names, x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
            ),
            critical=False,
        )
    signature_hash = None if isinstance(ca_key, mldsa.MLDSA87PrivateKey) else hashes.SHA256()
    certificate = builder.sign(ca_key, signature_hash)
    _write_private_key(key_path, key)
    certificate_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    return certificate, key


def _key_parameter_name(
    leaf_key_algorithm: LeafKeyAlgorithm,
    rsa_key_size: int = 2048,
    ec_curve: str = "secp256r1",
) -> str:
    if leaf_key_algorithm == "rsa":
        if rsa_key_size not in RSA_KEY_SIZES:
            raise ValueError(f"RSA key size must be one of {RSA_KEY_SIZES}")
        return f"rsa-{rsa_key_size}"
    elif leaf_key_algorithm == "ecdsa":
        if ec_curve not in EC_CURVES:
            raise ValueError(f"ECDSA curve must be one of {tuple(EC_CURVES)}")
        return f"ecdsa-{ec_curve}"
    elif leaf_key_algorithm == "ml-dsa-87":
        return "ml-dsa-87"
    else:
        raise ValueError(f"Unsupported key algorithm: {leaf_key_algorithm}")


def broker_certificate_files(
    directory: Path,
    leaf_key_algorithm: LeafKeyAlgorithm,
    rsa_key_size: int = 2048,
    ec_curve: str = "secp256r1",
) -> CertificateFiles:
    """Return the flat paths for one broker key parameter set."""
    name = f"broker-{_key_parameter_name(leaf_key_algorithm, rsa_key_size, ec_curve)}"
    return CertificateFiles(
        directory / f"ca-{name}.crt",
        directory / f"ca-{name}.key",
        directory / f"{name}.crt",
        directory / f"{name}.key",
    )


def ensure_broker_pki(
    directory: Path,
    ca_key_options: CAKeyOptions | None = None,
    leaf_key_algorithm: LeafKeyAlgorithm = "rsa",
    *,
    leaf_rsa_key_size: int = 2048,
    leaf_ec_curve: str = "secp256r1",
    server_name: str | None = None,
) -> CertificateFiles:
    """Create or reuse the broker CA and localhost server certificate."""
    files = broker_certificate_files(
        directory, leaf_key_algorithm, leaf_rsa_key_size, leaf_ec_curve
    )
    if not files.ca_certificate.exists() and not files.ca_key.exists() and (
        files.certificate.exists() or files.key.exists()
    ):
        raise FileNotFoundError(
            f"Broker CA files are missing for existing identity {files.certificate}"
        )
    ca_cert_path, ca_key_path, ca_certificate, ca_key = _create_ca(
        directory, "MQTTS Demo Broker Root CA", ca_key_options or CAKeyOptions(),
        files.ca_certificate.stem, previous_common_name="Demo MQTT Broker Root CA",
    )
    _create_leaf(
        files.certificate,
        files.key,
        "localhost",
        ca_certificate,
        ca_key,
        server=True,
        key_algorithm=leaf_key_algorithm,
        rsa_key_size=leaf_rsa_key_size,
        ec_curve=leaf_ec_curve,
        server_name=server_name,
    )
    if not verify_certificate_chain(files.certificate, files.ca_certificate):
        raise ValueError(f"Broker certificate {files.certificate} is not valid for {files.ca_certificate}")
    return CertificateFiles(ca_cert_path, ca_key_path, files.certificate, files.key)


def ensure_broker_pki_set(
    directory: Path,
    rsa_key_size: int = 2048,
    ec_curve: str = "secp256r1",
    profiles: tuple[TLSProfile, ...] = (TLSProfile.RSA, TLSProfile.ECDSA, TLSProfile.PQC),
) -> dict[TLSProfile, CertificateFiles]:
    """Create one broker CA and matching server identity for each TLS profile."""
    if rsa_key_size not in RSA_KEY_SIZES:
        raise ValueError(f"RSA key size must be one of {RSA_KEY_SIZES}")
    if ec_curve not in EC_CURVES:
        raise ValueError(f"ECDSA curve must be one of {tuple(EC_CURVES)}")

    identities: dict[TLSProfile, CertificateFiles] = {}
    for profile in profiles:
        if profile is TLSProfile.RSA:
            options = CAKeyOptions(algorithm="rsa", rsa_key_size=rsa_key_size)
            algorithm: LeafKeyAlgorithm = "rsa"
        elif profile is TLSProfile.ECDSA:
            options = CAKeyOptions(algorithm="ecdsa", ec_curve=ec_curve)
            algorithm = "ecdsa"
        elif profile is TLSProfile.PQC:
            options = CAKeyOptions(algorithm="ml-dsa-87")
            algorithm = "ml-dsa-87"
        else:
            raise ValueError(f"Unsupported broker TLS profile: {profile}")
        identities[profile] = ensure_broker_pki(
            directory,
            options,
            algorithm,
            leaf_rsa_key_size=rsa_key_size,
            leaf_ec_curve=ec_curve,
            server_name=BROKER_SNI_NAMES[profile],
        )
    return identities


def device_certificate_files(
    directory: Path,
    identity: str,
    leaf_key_algorithm: LeafKeyAlgorithm = "rsa",
    rsa_key_size: int = 2048,
    ec_curve: str = "secp256r1",
) -> CertificateFiles:
    """Return paths for a profile CA and an identity's client certificate."""
    validate_identity(identity)
    parameter = _key_parameter_name(leaf_key_algorithm, rsa_key_size, ec_curve)
    ca_name = f"ca-client-{parameter}"
    leaf_name = f"client-{identity}-{parameter}"
    return CertificateFiles(
        directory / f"{ca_name}.crt", directory / f"{ca_name}.key",
        directory / f"{leaf_name}.crt", directory / f"{leaf_name}.key",
    )


def ensure_device_certificate(
    directory: Path,
    identity: str,
    ca_key_options: CAKeyOptions | None = None,
    leaf_key_algorithm: LeafKeyAlgorithm = "rsa",
    *,
    leaf_rsa_key_size: int = 2048,
    leaf_ec_curve: str = "secp256r1",
) -> CertificateFiles:
    """Create or reuse the device CA and the requested device certificate."""
    files = device_certificate_files(
        directory, identity, leaf_key_algorithm, leaf_rsa_key_size, leaf_ec_curve
    )
    if not files.ca_certificate.exists() and not files.ca_key.exists() and directory.is_dir():
        suffix = files.certificate.name[len(f"client-{identity}"):]
        if any(
            path.is_file() and path.name.startswith("client-")
            and path.name.endswith((suffix, suffix[:-4] + ".key"))
            for path in directory.iterdir()
        ):
            raise FileNotFoundError(f"Device CA files are missing for profile {suffix[1:-4]}")
    ca_cert_path, ca_key_path, ca_certificate, ca_key = _create_ca(
        directory, "MQTTS Demo Client Root CA", ca_key_options or CAKeyOptions(),
        files.ca_certificate.stem, previous_common_name="Demo MQTT Device Root CA",
    )
    _create_leaf(
        files.certificate,
        files.key,
        identity,
        ca_certificate,
        ca_key,
        server=False,
        key_algorithm=leaf_key_algorithm,
        rsa_key_size=leaf_rsa_key_size,
        ec_curve=leaf_ec_curve,
    )
    if not verify_certificate_chain(files.certificate, files.ca_certificate):
        raise ValueError(f"Device certificate {files.certificate} is not valid for {files.ca_certificate}")
    return CertificateFiles(ca_cert_path, ca_key_path, files.certificate, files.key)


def load_certificate(path: Path) -> x509.Certificate:
    """Load a PEM X.509 certificate."""
    return x509.load_pem_x509_certificate(path.read_bytes())


def certificate_subject(certificate: x509.Certificate) -> str:
    """Return a readable RFC4514 subject name."""
    return certificate.subject.rfc4514_string()


def extract_identity(certificate: x509.Certificate) -> str:
    """Extract identity from URI SAN, DNS SAN, then Common Name."""
    try:
        san = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        uris = san.get_values_for_type(x509.UniformResourceIdentifier)
        if uris:
            uri = uris[0]
            parsed_uri = urlsplit(uri)
            identity = parsed_uri.path.rstrip("/").rsplit("/", 1)[-1] if parsed_uri.path else uri.rsplit(":", 1)[-1]
            return validate_identity(identity)
        dns_names = san.get_values_for_type(x509.DNSName)
        if dns_names:
            return validate_identity(dns_names[0])
    except x509.ExtensionNotFound:
        pass
    common_names = certificate.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    if not common_names:
        raise ValueError("Client certificate has no URI/DNS SAN or Common Name identity")
    return validate_identity(common_names[0].value)


def certificate_identity(certificate: x509.Certificate) -> CertificateIdentity:
    """Collect identity and logging fields from a certificate."""
    return CertificateIdentity(
        identity=extract_identity(certificate),
        subject=certificate_subject(certificate),
        issuer=certificate.issuer.rfc4514_string(),
        serial_number=format(certificate.serial_number, "x"),
        fingerprint_sha256=certificate.fingerprint(hashes.SHA256()).hex(),
    )


def verify_certificate_chain(certificate_path: Path, ca_path: Path) -> bool:
    """Validate a leaf certificate signature and validity against a single CA."""
    certificate = load_certificate(certificate_path)
    ca = load_certificate(ca_path)
    if certificate.issuer != ca.subject:
        return False
    now = datetime.now(timezone.utc)
    if certificate.not_valid_before_utc > now or certificate.not_valid_after_utc < now:
        return False
    try:
        public_key = ca.public_key()
        if isinstance(public_key, mldsa.MLDSA87PublicKey):
            public_key.verify(certificate.signature, certificate.tbs_certificate_bytes)
            return True
        algorithm = certificate.signature_hash_algorithm
        if algorithm is None:
            return False
        if isinstance(public_key, rsa.RSAPublicKey):
            public_key.verify(
                certificate.signature, certificate.tbs_certificate_bytes, padding.PKCS1v15(), algorithm
            )
        elif isinstance(public_key, ec.EllipticCurvePublicKey):
            public_key.verify(
                certificate.signature, certificate.tbs_certificate_bytes, ec.ECDSA(algorithm)
            )
        else:
            return False
    except (InvalidSignature, ValueError, TypeError):
        return False
    return True


def create_client_ssl_context(
    files: CertificateFiles,
    broker_ca: Path,
    tls_profile: TLSProfile | str = TLSProfile.DEFAULT,
    tls_version: str | None = None,
) -> ssl.SSLContext:
    """Create a TLS client context trusting the broker CA and presenting device credentials."""
    if not broker_ca.is_file():
        raise FileNotFoundError(f"Broker CA certificate not found: {broker_ca}")
    context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=str(broker_ca))
    configure_tls_context(context, tls_profile, tls_version)
    if tls_version is None and TLSProfile(tls_profile) is not TLSProfile.PQC:
        context.maximum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(str(files.certificate), str(files.key))
    return context
