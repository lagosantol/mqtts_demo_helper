# Copyright 2026 Avnet, Inc.
# SPDX-License-Identifier: Apache-2.0
"""Shared command-line arguments for CA key selection."""

import argparse

from mqtt_demo.pki import CAKeyOptions, EC_CURVES, RSA_KEY_SIZES
from mqtt_demo.tls import TLSProfile


def add_ca_key_arguments(parser: argparse.ArgumentParser) -> None:
    """Add optional CA key parameters to a command-line parser."""
    parser.add_argument("--ca-key-type", choices=("rsa", "ecdsa"), help="CA key type (default: rsa)")
    parser.add_argument("--ca-key-size", type=int, choices=RSA_KEY_SIZES, help="RSA CA key size (default: 4096)")
    parser.add_argument("--ca-curve", choices=tuple(EC_CURVES), help="ECDSA CA curve (default: secp256r1)")


def add_tls_profile_argument(
    parser: argparse.ArgumentParser,
    default: str = "rsa",
) -> None:
    """Add the TLS profile selection to a command-line parser."""
    parser.add_argument(
        "--tls-profile",
        choices=(TLSProfile.RSA.value, TLSProfile.ECDSA.value, TLSProfile.PQC.value),
        default=default,
        help="TLS identity algorithm: RSA, ECDSA, or ML-DSA-87 (PQC)",
    )


def ca_key_options_from_args(args: argparse.Namespace) -> CAKeyOptions:
    """Validate parsed CA arguments and convert them into a reusable model."""
    return CAKeyOptions(algorithm=args.ca_key_type, rsa_key_size=args.ca_key_size, ec_curve=args.ca_curve)


def tls_profile_from_args(args: argparse.Namespace) -> TLSProfile:
    """Convert the parsed TLS profile to its enum value."""
    return TLSProfile(args.tls_profile)
