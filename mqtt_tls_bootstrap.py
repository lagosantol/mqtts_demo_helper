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
    if args.tls_profile in {"rsa", "ecdsa", "pqc"}:
        os.environ.setdefault("MQTT_DEMO_TLS_PROFILE", args.tls_profile)
