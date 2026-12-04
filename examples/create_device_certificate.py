# Copyright 2026 Avnet, Inc.
# SPDX-License-Identifier: Apache-2.0
"""Create a test-device certificate and its CA."""

import argparse
import logging
from pathlib import Path

from mqtts_demo_helper.cli import (
    add_ca_key_arguments,
    add_debug_argument,
    ca_key_options_from_args,
    parse_device_profile,
)
from mqtts_demo_helper.constants import DEVICE_PKI_DIR
from mqtts_demo_helper.logging_utils import configure_logging, log_category
from mqtts_demo_helper.pki import (
    CAKeyOptions, CertificateFiles, EC_CURVES, RSA_KEY_SIZES,
    device_certificate_files, ensure_device_certificate,
)
from mqtts_demo_helper.tls import TLSProfile, validate_tls_profile
from mqtts_demo_helper.topics import validate_identity

LOGGER = logging.getLogger(__name__)


def create_device_credentials(
    identity: str,
    device_pki_dir: Path = DEVICE_PKI_DIR,
    ca_key_options: CAKeyOptions | None = None,
    tls_profile: TLSProfile | str = TLSProfile.DEFAULT,
    rsa_key_size: int = 2048,
    ec_curve: str = "secp256r1",
) -> CertificateFiles:
    """Create or reuse one device certificate and its CA."""
    validate_identity(identity)
    selected_profile = validate_tls_profile(tls_profile)
    if rsa_key_size not in RSA_KEY_SIZES:
        raise ValueError(f"RSA key size must be one of {RSA_KEY_SIZES}")
    if ec_curve not in EC_CURVES:
        raise ValueError(f"ECDSA curve must be one of {tuple(EC_CURVES)}")
    default_ca_options = {
        TLSProfile.RSA: CAKeyOptions(algorithm="rsa", rsa_key_size=rsa_key_size),
        TLSProfile.ECDSA: CAKeyOptions(algorithm="ecdsa", ec_curve=ec_curve),
        TLSProfile.PQC: CAKeyOptions(algorithm="ml-dsa-87"),
    }[selected_profile]
    has_ca_override = ca_key_options is not None and (
        ca_key_options.selected_algorithm is not None
        or ca_key_options.rsa_key_size is not None
        or ca_key_options.ec_curve is not None
    )
    leaf_key_algorithm = (
        "ml-dsa-87" if selected_profile is TLSProfile.PQC else selected_profile.value
    )
    existing_files = device_certificate_files(
        device_pki_dir, identity, leaf_key_algorithm, rsa_key_size, ec_curve
    )
    selected_ca_options = (
        ca_key_options if has_ca_override
        else None if existing_files.ca_certificate.exists()
        else default_ca_options
    )
    files = ensure_device_certificate(
        device_pki_dir,
        identity,
        selected_ca_options,
        leaf_key_algorithm,
        leaf_rsa_key_size=rsa_key_size,
        leaf_ec_curve=ec_curve,
    )
    log_category(
        LOGGER,
        "INFO",
        "Created/reused certificate for %s: %s; client CA: %s",
        identity,
        files.certificate,
        files.ca_certificate,
    )
    return files


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Create an MQTT demo device certificate and its CA."
    )
    parser.add_argument("--identity", required=True, help="Device identity, for example device001")
    parser.add_argument("--device-pki", type=Path, default=DEVICE_PKI_DIR)
    add_ca_key_arguments(parser)
    add_debug_argument(parser)
    parser.add_argument(
        "--tls-profile",
        action="append",
        type=parse_device_profile,
        metavar="ALGO[-SIZE_OR_CURVE]",
        help="TLS profile: RSA[-size], ECDSA[-curve], or ML-DSA-87; repeat for multiple certificates",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    configure_logging(logging.DEBUG if args.debug else logging.INFO)
    try:
        ca_options = ca_key_options_from_args(args)
        profiles = args.tls_profile or [parse_device_profile("rsa")]
        for profile in profiles:
            create_device_credentials(
                args.identity,
                args.device_pki,
                ca_options,
                profile.profile,
                profile.rsa_key_size,
                profile.ecdsa_curve,
            )
    except (OSError, RuntimeError, ValueError) as exc:
        raise SystemExit(f"Device certificate setup failed: {exc}") from exc


if __name__ == "__main__":
    main()
