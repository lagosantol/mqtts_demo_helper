# Copyright 2026 Avnet, Inc.
# SPDX-License-Identifier: Apache-2.0
"""Shared command-line arguments for CA key selection."""

import argparse

from mqtts_demo_helper.pki import CAKeyOptions, EC_CURVES, RSA_KEY_SIZES
from mqtts_demo_helper.profiles import BrokerProfile, parse_broker_profile
from mqtts_demo_helper.tls import TLSProfile


def add_ca_key_arguments(parser: argparse.ArgumentParser) -> None:
    """Add optional CA key parameters to a command-line parser."""
    parser.add_argument("--ca-key-type", choices=("rsa", "ecdsa"), help="CA key type (default: rsa)")
    parser.add_argument("--ca-key-size", type=int, choices=RSA_KEY_SIZES, help="RSA CA key size (default: 4096)")
    parser.add_argument("--ca-curve", choices=tuple(EC_CURVES), help="ECDSA CA curve (default: secp256r1)")


def add_debug_argument(parser: argparse.ArgumentParser) -> None:
    """Enable diagnostic logging for a command."""
    parser.add_argument("-D", "--debug", action="store_true", help="Show debug messages")


def add_tls_profile_argument(
    parser: argparse.ArgumentParser,
    default: str = "rsa",
) -> None:
    """Add the TLS profile selection to a command-line parser."""
    parser.add_argument(
        "--tls-profile",
        type=parse_broker_profile,
        default=default,
        metavar="ALGO[-SIZE_OR_CURVE][:TLSVERSION][:PORT]",
        help="TLS profile, including optional version and port",
    )


def parse_device_profile(value: str) -> BrokerProfile:
    """Parse a device identity without broker-only version and port suffixes."""
    if ":" in value:
        raise argparse.ArgumentTypeError("Device profiles cannot include TLS version or port")
    return parse_broker_profile(value)


def ca_key_options_from_args(args: argparse.Namespace) -> CAKeyOptions:
    """Validate parsed CA arguments and convert them into a reusable model."""
    return CAKeyOptions(algorithm=args.ca_key_type, rsa_key_size=args.ca_key_size, ec_curve=args.ca_curve)


def tls_profile_from_args(args: argparse.Namespace) -> TLSProfile:
    """Convert the parsed TLS profile to its enum value."""
    return args.tls_profile.profile
