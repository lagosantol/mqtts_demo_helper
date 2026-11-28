# Copyright 2026 Avnet, Inc.
# SPDX-License-Identifier: Apache-2.0
"""Create a test-device certificate and add its CA to the broker trust folder."""

import argparse
import logging
from pathlib import Path

from mqtt_demo.cli import (
    add_ca_key_arguments,
    add_tls_profile_argument,
    ca_key_options_from_args,
    tls_profile_from_args,
)
from mqtt_demo.constants import DEVICE_PKI_DIR
from mqtt_demo.logging_utils import configure_logging, log_category
from mqtt_demo.pki import CAKeyOptions, CertificateFiles, EC_CURVES, RSA_KEY_SIZES, ensure_device_certificate
from mqtt_demo.tls import TLSProfile, validate_tls_profile
from mqtt_demo.topics import validate_identity

LOGGER = logging.getLogger(__name__)
DEFAULT_CLIENT_CA_DIR = Path("client-ca")


def create_device_credentials(
    identity: str,
    device_pki_dir: Path = DEVICE_PKI_DIR,
    client_ca_dir: Path = DEFAULT_CLIENT_CA_DIR,
    ca_key_options: CAKeyOptions | None = None,
    tls_profile: TLSProfile | str = TLSProfile.DEFAULT,
    rsa_key_size: int = 2048,
    ec_curve: str = "secp256r1",
) -> CertificateFiles:
    """Create/reuse one device certificate and install its public CA for the broker."""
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
    files = ensure_device_certificate(
        device_pki_dir,
        identity,
        ca_key_options if has_ca_override else default_ca_options,
        leaf_key_algorithm,
        leaf_rsa_key_size=rsa_key_size,
        leaf_ec_curve=ec_curve,
    )
    client_ca_dir.mkdir(parents=True, exist_ok=True)
    trusted_ca_path = client_ca_dir / f"device-root-ca-{selected_profile.value}.pem"
    trusted_ca_path.write_bytes(files.ca_certificate.read_bytes())
    log_category(
        LOGGER,
        "INFO",
        "Created/reused certificate for %s: %s; added client CA: %s",
        identity,
        files.certificate,
        trusted_ca_path,
    )
    return files


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Create an MQTT demo device certificate and trust its CA in the broker."
    )
    parser.add_argument("--identity", required=True, help="Device identity, for example device001")
    parser.add_argument("--device-pki", type=Path, default=DEVICE_PKI_DIR)
    parser.add_argument("--client-ca", type=Path, default=DEFAULT_CLIENT_CA_DIR)
    add_ca_key_arguments(parser)
    add_tls_profile_argument(parser)
    parser.add_argument("--rsa-key-size", type=int, choices=RSA_KEY_SIZES, default=2048)
    parser.add_argument("--ecdsa-curve", choices=tuple(EC_CURVES), default="secp256r1")
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    configure_logging()
    try:
        create_device_credentials(
            args.identity,
            args.device_pki,
            args.client_ca,
            ca_key_options_from_args(args),
            tls_profile_from_args(args),
            args.rsa_key_size,
            args.ecdsa_curve,
        )
    except (OSError, RuntimeError, ValueError) as exc:
        raise SystemExit(f"Device certificate setup failed: {exc}") from exc


if __name__ == "__main__":
    main()
