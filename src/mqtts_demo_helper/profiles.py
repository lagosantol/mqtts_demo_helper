# Copyright 2026 Avnet, Inc.
# SPDX-License-Identifier: Apache-2.0
"""Parse broker profile, protocol version, and port specifications."""

import argparse
from dataclasses import dataclass
import re

from mqtts_demo_helper.constants import BROKER_PORTS
from mqtts_demo_helper.pki import EC_CURVES, RSA_KEY_SIZES
from mqtts_demo_helper.tls import TLSProfile


@dataclass(frozen=True)
class BrokerProfile:
    profile: TLSProfile
    port: int
    tls_version: str
    explicit_port: bool = False
    rsa_key_size: int = 2048
    ecdsa_curve: str = "secp256r1"
    explicit_key_parameter: bool = False


def format_tls_profile(
    profile: TLSProfile, rsa_key_size: int, ecdsa_curve: str, tls_version: str, port: int
) -> str:
    """Return a canonical profile suitable for display and command-line use."""
    if profile is TLSProfile.RSA:
        identity = f"RSA-{rsa_key_size}"
    elif profile is TLSProfile.ECDSA:
        identity = f"ECDSA-{ecdsa_curve}"
    elif profile is TLSProfile.PQC:
        identity = "ML-DSA-87"
    else:
        raise ValueError(f"Unsupported TLS profile: {profile}")
    return f"{identity}:TLS{tls_version}:{port}"


def parse_broker_profile(
    value: str,
) -> BrokerProfile:
    match = re.fullmatch(
        r"(?P<profile>ML-DSA-87|ML-DSA|RSA|ECDSA|PQC)(?:-(?P<key_parameter>[^:]+))?"
        r"(?::TLS(?P<version>1\.[23]))?(?::(?P<port>[0-9]+))?",
        value,
        re.IGNORECASE,
    )
    if match is None:
        raise argparse.ArgumentTypeError(
            f"Invalid TLS profile specification: {value!r}. Expected "
            "<algo>[-<curve-or-size>][:TLS<version>][:<port>]"
        )

    profile_name = match.group("profile").lower()
    profile = (
        TLSProfile.PQC
        if profile_name in {"ml-dsa", "ml-dsa-87", "pqc"}
        else TLSProfile(profile_name)
    )

    key_parameter = match.group("key_parameter")
    version = match.group("version") or ("1.3" if profile is TLSProfile.PQC else "1.2")
    port_text = match.group("port")
    port = int(port_text) if port_text is not None else None
    if port is not None and not 1 <= port <= 65535:
        raise argparse.ArgumentTypeError("TLS profile port must be between 1 and 65535")
    rsa_key_size = 2048
    ecdsa_curve = "secp256r1"
    if key_parameter is not None:
        if profile is TLSProfile.RSA and key_parameter.isascii() and key_parameter.isdecimal():
            rsa_key_size = int(key_parameter)
            if rsa_key_size not in RSA_KEY_SIZES:
                raise argparse.ArgumentTypeError("RSA key size must be 2048, 3072, or 4096")
        elif profile is TLSProfile.ECDSA and key_parameter in EC_CURVES:
            ecdsa_curve = key_parameter
        else:
            raise argparse.ArgumentTypeError(
                f"Invalid {profile.name} key parameter: {key_parameter!r}"
            )
    if profile is TLSProfile.PQC and version != "1.3":
        raise argparse.ArgumentTypeError("The ML-DSA profile requires TLS 1.3")
    return BrokerProfile(
        profile=profile,
        port=port if port is not None else BROKER_PORTS[profile.value],
        tls_version=version,
        explicit_port=port is not None,
        rsa_key_size=rsa_key_size,
        ecdsa_curve=ecdsa_curve,
        explicit_key_parameter=key_parameter is not None,
    )


def assign_default_ports(specs: list[BrokerProfile], use_all_profiles_default: bool = False) -> list[BrokerProfile]:
    """Apply profile-set-specific default ports without changing explicit ports."""
    active = {spec.profile for spec in specs}
    if use_all_profiles_default:
        defaults = {
            TLSProfile.RSA: 8883,
            TLSProfile.ECDSA: 18883,
            TLSProfile.PQC: 28883,
        }
    else:
        defaults = {
            TLSProfile.RSA: 8883,
            TLSProfile.ECDSA: 18883 if TLSProfile.RSA in active else 8883,
            TLSProfile.PQC: 8883 if len(active) == 1 else 28883,
        }
    return [
        spec if spec.explicit_port else BrokerProfile(
            profile=spec.profile,
            port=defaults[spec.profile],
            tls_version=spec.tls_version,
            rsa_key_size=spec.rsa_key_size,
            ecdsa_curve=spec.ecdsa_curve,
            explicit_key_parameter=spec.explicit_key_parameter,
        )
        for spec in specs
    ]
