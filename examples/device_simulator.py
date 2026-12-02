# Copyright 2026 Avnet, Inc.
# SPDX-License-Identifier: Apache-2.0
"""Optional test-client CLI for the local mTLS MQTT broker."""

import argparse
from pathlib import Path

from mqtt_tls_bootstrap import configure_cli_tls_profile

configure_cli_tls_profile()

from mqtt_demo.constants import MODES
from mqtt_demo.device import DeviceSimulator
from mqtt_demo.logging_utils import configure_logging
from mqtt_demo.cli import add_tls_profile_argument, tls_profile_from_args
from mqtt_demo.pki import EC_CURVES, RSA_KEY_SIZES


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Simulate an mTLS-authenticated MQTT device.")
    parser.add_argument("--identity", required=True)
    parser.add_argument("--broker", required=True, help="Broker DNS name or IP address")
    parser.add_argument("--mode", choices=MODES, default="generic")
    parser.add_argument("--port", type=int)
    parser.add_argument("--device-pki", type=Path, default=Path("device-pki"))
    parser.add_argument("--broker-pki", type=Path, default=Path("broker-pki"))
    add_tls_profile_argument(parser)
    parser.add_argument("--rsa-key-size", type=int, choices=RSA_KEY_SIZES, default=2048)
    parser.add_argument("--ecdsa-curve", choices=tuple(EC_CURVES), default="secp256r1")
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    tls_profile = tls_profile_from_args(args)
    configure_logging()
    device: DeviceSimulator | None = None
    try:
        device = DeviceSimulator(
            identity=args.identity,
            broker=args.broker,
            mode=args.mode,
            port=args.port,
            pki_dir=args.device_pki,
            broker_pki_dir=args.broker_pki,
            tls_profile=tls_profile,
            rsa_key_size=args.rsa_key_size,
            ec_curve=args.ecdsa_curve,
        )
        device.prepare()
        print(device.startup_information(), flush=True)
        device.run()
    except KeyboardInterrupt:
        print("\nDevice stopped.", flush=True)
    except (OSError, ValueError, RuntimeError) as exc:
        raise SystemExit(f"Device startup failed: {exc}") from exc
    finally:
        if device is not None:
            device.stop()


if __name__ == "__main__":
    main()
