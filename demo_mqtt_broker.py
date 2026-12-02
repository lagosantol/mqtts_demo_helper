# Copyright 2026 Avnet, Inc.
# SPDX-License-Identifier: Apache-2.0
"""CLI entry point for the local mutual-TLS MQTT broker."""

import argparse
from pathlib import Path

from mqtt_tls_bootstrap import configure_cli_tls_profile

configure_cli_tls_profile()

import mqtt_demo
import asyncio

from mqtt_demo.broker import BrokerApplication
from mqtt_demo.constants import BROKER_PORTS, DEFAULT_ECHO_DELAY_SECONDS, MODES
from mqtt_demo.logging_utils import configure_logging
from mqtt_demo.pki import EC_CURVES, RSA_KEY_SIZES
from mqtt_demo.tls import TLSProfile


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Run the offline mTLS MQTT demonstration broker.")
    parser.add_argument("--mode", choices=MODES, default="generic")
    parser.add_argument(
        "--client-ca",
        type=Path,
        required=True,
        help="PEM client CA certificate/chain file, or folder containing PEM files",
    )
    parser.add_argument("--echo-delay", type=float, default=DEFAULT_ECHO_DELAY_SECONDS)
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int)
    parser.add_argument("--broker-pki", type=Path, default=Path("broker-pki"))
    parser.add_argument(
        "--tls-profile",
        choices=tuple(profile.value for profile in (TLSProfile.RSA, TLSProfile.ECDSA, TLSProfile.PQC)),
        default=TLSProfile.RSA.value,
        help="Broker TLS identity and isolated TLS policy (default: rsa)",
    )
    parser.add_argument("--rsa-key-size", type=int, choices=RSA_KEY_SIZES, default=2048)
    parser.add_argument("--ecdsa-curve", choices=tuple(EC_CURVES), default="secp256r1")
    return parser.parse_args()


async def _run(application: BrokerApplication) -> None:
    await application.start()
    print(application.startup_information(), flush=True)
    try:
        await asyncio.Event().wait()
    finally:
        await application.stop()


def main() -> None:
    args = parse_args()
    profile = TLSProfile(args.tls_profile)
    port = args.port if args.port is not None else BROKER_PORTS[profile.value]
    configure_logging()
    try:
        asyncio.run(
            _run(
                BrokerApplication(
                    client_ca=args.client_ca,
                    mode=args.mode,
                    echo_delay=args.echo_delay,
                    host=args.host,
                    port=port,
                    pki_dir=args.broker_pki,
                    rsa_key_size=args.rsa_key_size,
                    ec_curve=args.ecdsa_curve,
                    tls_profile=profile,
                )
            )
        )
    except KeyboardInterrupt:
        print("\nBroker stopped.", flush=True)
    except (OSError, ValueError, RuntimeError) as exc:
        raise SystemExit(f"Broker startup failed: {exc}") from exc


if __name__ == "__main__":
    main()
