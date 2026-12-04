# Copyright 2026 Avnet, Inc.
# SPDX-License-Identifier: Apache-2.0
"""Fail-closed OpenSSL configuration for isolated TLS policy processes."""

import os
from pathlib import Path
import sys


OPENSSL_CLASSICAL_CONFIG = Path(__file__).with_name("openssl-classical.cnf").resolve()
OPENSSL_PQC_CONFIG = Path(__file__).with_name("openssl-pqc.cnf").resolve()
_CONFIGS = {
    "classical": OPENSSL_CLASSICAL_CONFIG,
    "pqc": OPENSSL_PQC_CONFIG,
}


def configure_openssl() -> str:
    """Require the bundled TLS policy before OpenSSL initializes."""
    requested_profile = os.environ.get("MQTT_DEMO_TLS_PROFILE")
    configured_path = os.environ.get("OPENSSL_CONF")

    if requested_profile is None:
        if configured_path is None:
            requested_profile = "rsa"
        else:
            resolved_path = Path(configured_path).resolve()
            configured_policy = next(
                (name for name, path in _CONFIGS.items() if path == resolved_path),
                None,
            )
            if configured_policy is None:
                raise RuntimeError(
                    "OPENSSL_CONF must point to the bundled classical or PQC policy "
                    "configuration for this broker."
                )
            requested_profile = "pqc" if configured_policy == "pqc" else "rsa"

    if requested_profile not in {"rsa", "ecdsa", "pqc"}:
        raise RuntimeError(
            "MQTT_DEMO_TLS_PROFILE must be rsa, ecdsa, or pqc; "
            f"got {requested_profile!r}."
        )
    policy = "pqc" if requested_profile == "pqc" else "classical"
    expected_path = _CONFIGS[policy]

    if configured_path is not None:
        if Path(configured_path).resolve() != expected_path:
            raise RuntimeError(
                f"The {requested_profile.upper()} profile requires OPENSSL_CONF="
                f"{expected_path}. Do not share one OpenSSL policy between "
                "classical and PQC broker processes."
            )
    elif "ssl" in sys.modules:
        raise RuntimeError(
            "The ssl module was imported before its TLS policy was configured. "
            "Set OPENSSL_CONF to the profile's bundled configuration before "
            "starting Python."
        )
    else:
        os.environ["OPENSSL_CONF"] = str(expected_path)

    return policy
