# Copyright 2026 Avnet, Inc.
# SPDX-License-Identifier: Apache-2.0
"""CLI entry point for the local mutual-TLS MQTT broker."""

import argparse
import importlib.util
import logging
import os
from pathlib import Path
import signal
import sys


def _exit_on_break(signum, frame) -> None:
    raise SystemExit(130)


# Python's default Ctrl+Break action is abrupt termination (0xC000013A); until main()
# installs the KeyboardInterrupt handler, exit quietly instead of dying mid-import.
if os.name == "nt":
    signal.signal(signal.SIGBREAK, _exit_on_break)

from mqtt_tls_bootstrap import configure_cli_tls_profile

# The supervisor imports the package with a classical policy; its children
# receive their own policies before importing it.
bootstrap_parser = argparse.ArgumentParser(add_help=False)
bootstrap_parser.add_argument("--tls-profile", action="append")
bootstrap_args, _ = bootstrap_parser.parse_known_args()
if not bootstrap_args.tls_profile or len(bootstrap_args.tls_profile) > 1:
    package_spec = importlib.util.find_spec("mqtts_demo_helper")
    if package_spec is None or package_spec.origin is None:
        raise RuntimeError("Cannot locate the mqtts_demo_helper package")
    os.environ["OPENSSL_CONF"] = str(Path(package_spec.origin).with_name("openssl-classical.cnf"))
    os.environ["MQTT_DEMO_TLS_PROFILE"] = "rsa"

configure_cli_tls_profile()

import mqtts_demo_helper
import asyncio

from mqtts_demo_helper.broker import BrokerApplication
from mqtts_demo_helper.cli import add_debug_argument
from mqtts_demo_helper.constants import DEFAULT_ECHO_DELAY_SECONDS, MODES
from mqtts_demo_helper.logging_utils import configure_logging, log_information
from mqtts_demo_helper.launcher import launch_brokers
from mqtts_demo_helper.profiles import (
    assign_default_ports,
    parse_broker_profile,
)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Run the offline mTLS MQTT demonstration broker.")
    parser.add_argument("--mode", choices=MODES, default="generic")
    parser.add_argument(
        "--client-ca",
        type=Path,
        default=Path("client-ca"),
        help="PEM client CA certificate/chain file, or folder containing PEM files",
    )
    parser.add_argument("--echo-delay", type=float, default=DEFAULT_ECHO_DELAY_SECONDS)
    parser.add_argument("--broker-pki", type=Path, default=Path("broker-pki"))
    parser.add_argument(
        "--tls-profile",
        action="append",
        metavar="ALGO[-KEYPARAM][:TLSVERSION][:PORT]",
        help="Repeat per broker: ALGO[-SIZE_OR_CURVE][:TLSVERSION][:PORT]",
    )
    parser.add_argument("--log-file", type=Path, help="Append combined output to a file when launching multiple profiles")
    add_debug_argument(parser)
    args = parser.parse_args()
    use_all_profiles_default = not args.tls_profile
    profile_values = args.tls_profile or ["rsa", "ecdsa", "pqc"]
    try:
        args.tls_profile = [
            parse_broker_profile(value)
            for value in profile_values
        ]
    except argparse.ArgumentTypeError as exc:
        parser.error(str(exc))
    args.tls_profile = assign_default_ports(args.tls_profile, use_all_profiles_default)
    if len({spec.port for spec in args.tls_profile}) != len(args.tls_profile):
        parser.error("each TLS profile must use a different port")
    if len(args.tls_profile) == 1 and not args.tls_profile[0].explicit_port:
        # A standalone ECDSA or PQC listener can use the conventional first port.
        args.tls_profile = assign_default_ports(args.tls_profile)
    if args.log_file is not None and len(args.tls_profile) == 1:
        parser.error("--log-file requires multiple TLS profiles")
    return args


async def _run(application: BrokerApplication) -> None:
    await application.start()
    log_information(
        logging.getLogger(__name__),
        application.startup_information(supervised=os.environ.get("MQTT_DEMO_SUPERVISED") == "1"),
    )
    try:
        await asyncio.Event().wait()
    finally:
        await application.stop()


def main() -> None:
    args = parse_args()
    if os.name == "nt":
        signal.signal(signal.SIGBREAK, signal.default_int_handler)
    configure_logging(logging.DEBUG if args.debug else logging.INFO)
    if len(args.tls_profile) > 1:
        try:
            launch_brokers(args)
        except (OSError, ValueError, RuntimeError) as exc:
            raise SystemExit(f"Broker launcher failed: {exc}") from exc
        return
    spec = args.tls_profile[0]
    try:
        asyncio.run(
            _run(
                BrokerApplication(
                    client_ca=args.client_ca,
                    mode=args.mode,
                    echo_delay=args.echo_delay,
                    port=spec.port,
                    pki_dir=args.broker_pki,
                    tls_profile=spec.profile,
                    tls_version=spec.tls_version,
                    rsa_key_size=spec.rsa_key_size,
                    ec_curve=spec.ecdsa_curve,
                )
            )
        )
    except KeyboardInterrupt:
        log_information(logging.getLogger(__name__), "Broker stopped.")
    except (OSError, ValueError, RuntimeError) as exc:
        raise SystemExit(f"Broker startup failed: {exc}") from exc


if __name__ == "__main__":
    main()
