# Copyright 2026 Avnet, Inc.
# SPDX-License-Identifier: Apache-2.0
"""TLS profile selection and runtime requirements."""

from enum import StrEnum
import ssl

from mqtts_demo_helper import TLS_POLICY


class TLSProfile(StrEnum):
    """Supported TLS configuration profiles."""

    DEFAULT = "default"
    RSA = "rsa"
    ECDSA = "ecdsa"
    PQC = "pqc"


BROKER_SNI_NAMES = {
    TLSProfile.RSA: "rsa.broker.local",
    TLSProfile.ECDSA: "ecdsa.broker.local",
    TLSProfile.PQC: "pqc.broker.local",
}


def validate_tls_profile(profile: TLSProfile | str) -> TLSProfile:
    """Validate certificate algorithm support for a TLS profile."""
    selected = TLSProfile(profile)
    if selected is TLSProfile.DEFAULT:
        selected = TLSProfile.RSA
    if selected is TLSProfile.PQC:
        try:
            from cryptography.hazmat.primitives.asymmetric import mldsa
        except ImportError as exc:
            raise RuntimeError(
                "The PQC TLS profile requires cryptography with ML-DSA-87 support (version 44 or newer)"
            ) from exc
        if not hasattr(mldsa, "MLDSA87PrivateKey"):
            raise RuntimeError("The installed cryptography package does not provide ML-DSA-87")
    return selected


def validate_tls_policy(profile: TLSProfile | str) -> TLSProfile:
    """Require the process-wide OpenSSL policy that matches the TLS profile."""
    selected = validate_tls_profile(profile)
    expected_policy = "pqc" if selected is TLSProfile.PQC else "classical"
    if TLS_POLICY != expected_policy:
        raise RuntimeError(
            f"The {selected.value.upper()} TLS profile requires the "
            f"{expected_policy} OpenSSL policy. Start it in a separate process "
            "with the matching OPENSSL_CONF."
        )
    if selected is TLSProfile.PQC and ssl.OPENSSL_VERSION_INFO < (3, 5, 0):
        raise RuntimeError(
            "The PQC TLS profile with MLKEM768 requires OpenSSL 3.5 or newer; "
            f"this Python uses {ssl.OPENSSL_VERSION}"
        )
    return selected


def resolve_tls_version(
    profile: TLSProfile | str,
    tls_version: str | None = None,
) -> ssl.TLSVersion:
    """Resolve and validate the TLS version for a profile."""
    selected = validate_tls_policy(profile)
    if tls_version is not None and tls_version not in {"1.2", "1.3"}:
        raise ValueError("TLS version must be '1.2' or '1.3'")
    if selected is TLSProfile.PQC and tls_version == "1.2":
        raise ValueError("The PQC TLS profile requires TLS 1.3; TLS 1.2 is not supported")
    selected_version = tls_version or ("1.3" if selected is TLSProfile.PQC else "1.2")
    return ssl.TLSVersion.TLSv1_3 if selected_version == "1.3" else ssl.TLSVersion.TLSv1_2


def configure_tls_context(
    context: ssl.SSLContext,
    profile: TLSProfile | str,
    tls_version: str | None = None,
) -> None:
    """Apply the protocol version and session policy for one isolated profile."""
    version = resolve_tls_version(profile, tls_version)
    context.minimum_version = version
    context.maximum_version = version
    context.options |= ssl.OP_NO_TICKET
