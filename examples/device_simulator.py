# Copyright 2026 Avnet, Inc.
# SPDX-License-Identifier: Apache-2.0
"""Optional test-client CLI for the local mTLS MQTT broker."""

import argparse
import ipaddress
import logging
from pathlib import Path

from mqtt_tls_bootstrap import configure_cli_tls_profile

configure_cli_tls_profile()

from mqtts_demo_helper.constants import MODES
from mqtts_demo_helper.device import DeviceSimulator
from mqtts_demo_helper.logging_utils import configure_logging, log_information
from mqtts_demo_helper.cli import add_debug_argument, add_tls_profile_argument, tls_profile_from_args


def parse_broker_address(value: str) -> tuple[str, int | None]:
    """Parse a hostname or IP address and an optional port."""
    host: str
    port_text: str | None = None
    if value.startswith("["):
        closing = value.find("]")
        if closing < 0:
            raise argparse.ArgumentTypeError("Invalid bracketed IPv6 broker address")
        host = value[1:closing]
        try:
            ipaddress.IPv6Address(host)
        except ValueError as exc:
            raise argparse.ArgumentTypeError("Invalid IPv6 broker address") from exc
        suffix = value[closing + 1:]
        if suffix:
            if not suffix.startswith(":"):
                raise argparse.ArgumentTypeError("Invalid broker address suffix")
            port_text = suffix[1:]
    else:
        if value.count(":") > 1:
            raise argparse.ArgumentTypeError("IPv6 broker addresses must use brackets")
        host, separator, port_value = value.partition(":")
        if separator:
            port_text = port_value
    if not host or any(char.isspace() for char in host) or any(
        char in host for char in "[]/@?#\\"
    ):
        raise argparse.ArgumentTypeError("Broker hostname must be a non-empty hostname or IP address")
    port = None
    if port_text is not None:
        if not port_text.isascii() or not port_text.isdecimal():
            raise argparse.ArgumentTypeError("Broker port must be a number between 1 and 65535")
        port = int(port_text)
        if not 1 <= port <= 65535:
            raise argparse.ArgumentTypeError("Broker port must be between 1 and 65535")
    return host, port


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Simulate an mTLS-authenticated MQTT device.")
    parser.add_argument("--identity", required=True)
    parser.add_argument(
        "--broker", required=True, type=parse_broker_address,
        metavar="HOST[:PORT]", help="Broker hostname or IP address and optional port",
    )
    parser.add_argument("--mode", choices=MODES, default="generic")
    parser.add_argument("--device-pki", type=Path, default=Path("device-pki"))
    parser.add_argument("--broker-pki", type=Path, default=Path("broker-pki"))
    add_tls_profile_argument(parser)
    add_debug_argument(parser)
    args = parser.parse_args()
    if (
        args.broker[1] is not None
        and args.tls_profile.explicit_port
        and args.broker[1] != args.tls_profile.port
    ):
        parser.error("broker address and TLS profile specify different ports")
    return args


def main() -> None:
    args = parse_args()
    tls_profile = tls_profile_from_args(args)
    configure_logging(logging.DEBUG if args.debug else logging.INFO)
    device: DeviceSimulator | None = None
    try:
        device = DeviceSimulator(
            identity=args.identity,
            broker=args.broker[0],
            mode=args.mode,
            port=args.broker[1] if args.broker[1] is not None else args.tls_profile.port,
            pki_dir=args.device_pki,
            broker_pki_dir=args.broker_pki,
            tls_profile=tls_profile,
            tls_version=args.tls_profile.tls_version,
            rsa_key_size=args.tls_profile.rsa_key_size,
            ec_curve=args.tls_profile.ecdsa_curve,
        )
        device.prepare()
        log_information(logging.getLogger(__name__), device.startup_information())
        device.run()
    except KeyboardInterrupt:
        log_information(logging.getLogger(__name__), "Device stopped.")
    except (OSError, ValueError, RuntimeError) as exc:
        raise SystemExit(f"Device startup failed: {exc}") from exc
    finally:
        if device is not None:
            device.stop()


if __name__ == "__main__":
    main()
