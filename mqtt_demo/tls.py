# Copyright 2026 Avnet, Inc.
# SPDX-License-Identifier: Apache-2.0
"""TLS profile selection and runtime requirements."""

from enum import StrEnum
import ssl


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
    """Validate profile requirements before creating PKI or TLS contexts."""
    selected = TLSProfile(profile)
    if selected is TLSProfile.DEFAULT:
        selected = TLSProfile.RSA
    if selected is TLSProfile.PQC:
        if ssl.OPENSSL_VERSION_INFO < (3, 5, 0):
            raise RuntimeError(
                "The PQC TLS profile requires OpenSSL 3.5 or newer; "
                f"this Python uses {ssl.OPENSSL_VERSION}"
            )
        try:
            from cryptography.hazmat.primitives.asymmetric import mldsa
        except ImportError as exc:
            raise RuntimeError(
                "The PQC TLS profile requires cryptography with ML-DSA-87 support (version 44 or newer)"
            ) from exc
        if not hasattr(mldsa, "MLDSA87PrivateKey"):
            raise RuntimeError("The installed cryptography package does not provide ML-DSA-87")
    return selected


def configure_tls_context(context: ssl.SSLContext, profile: TLSProfile | str) -> None:
    """Apply the protocol version required by the selected TLS profile."""
    selected = validate_tls_profile(profile)
    context.minimum_version = ssl.TLSVersion.TLSv1_3 if selected is TLSProfile.PQC else ssl.TLSVersion.TLSv1_2
