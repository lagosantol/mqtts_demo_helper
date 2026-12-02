# Copyright 2026 Avnet, Inc.
# SPDX-License-Identifier: Apache-2.0
"""Offline mutual-TLS MQTT demonstration platform."""

from mqtt_demo.openssl_config import configure_openssl

TLS_POLICY = configure_openssl()

__version__ = "1.1.1"
