# Copyright 2026 Avnet, Inc.
# SPDX-License-Identifier: Apache-2.0
"""Select the OpenSSL policy before importing the MQTT package."""

import argparse
import os


def configure_cli_tls_profile() -> None:
    """Pass the selected command-line profile to package initialization."""
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--tls-profile")
    args, _ = parser.parse_known_args()
    if args.tls_profile:
        profile_spec = args.tls_profile.split(":", 1)[0].lower()
        if profile_spec.startswith("rsa-"):
            profile_spec = "rsa"
        elif profile_spec.startswith("ecdsa-"):
            profile_spec = "ecdsa"
        elif profile_spec in {"ml-dsa", "ml-dsa-87"}:
            profile_spec = "pqc"
        if profile_spec in {"rsa", "ecdsa", "pqc"}:
            os.environ.setdefault("MQTT_DEMO_TLS_PROFILE", profile_spec)
