# Copyright 2026 Avnet, Inc.
# SPDX-License-Identifier: Apache-2.0
"""Reusable local mTLS MQTT broker application."""

from __future__ import annotations

import asyncio
import logging
import ssl
from pathlib import Path
from typing import Any

from amqtt.broker import Broker
from amqtt.contexts import Action, ListenerConfig, ListenerType
from amqtt.events import BrokerEvents
from amqtt.mqtt.protocol.broker_handler import BrokerProtocolHandler
from amqtt.session import Session

from mqtts_demo_helper.constants import BROKER_HOST, BROKER_PORTS, BROKER_PKI_DIR, DEFAULT_ECHO_DELAY_SECONDS
from mqtts_demo_helper.logging_utils import log_category
from mqtts_demo_helper.models import Mode
from mqtts_demo_helper.pki import (
    CertificateFiles,
    ClientCAStore,
    ensure_broker_pki_set,
)
from mqtts_demo_helper.profiles import format_tls_profile
from mqtts_demo_helper.tls import BROKER_SNI_NAMES, TLSProfile, validate_tls_policy

LOGGER = logging.getLogger(__name__)


class DemoBroker(Broker):
    """AMQTT broker with AWS shadow topic compatibility and delayed echoes."""

    def __init__(
        self,
        config: dict[str, Any],
        client_ca_store: ClientCAStore,
        certificate_files: dict[TLSProfile, CertificateFiles],
        tls_version: str | None = None,
    ) -> None:
        self.client_ca_store = client_ca_store
        self.certificate_files = certificate_files
        self.tls_version = tls_version
        super().__init__(config)

    def _create_ssl_context(self, listener: ListenerConfig) -> ssl.SSLContext:
        """Create the profile context and reject TLS SNI for another profile."""
        fallback_profile = next(iter(self.certificate_files))
        fallback = self.certificate_files[fallback_profile]
        context = self.client_ca_store.create_server_ssl_context(
            fallback.certificate,
            fallback.key,
            fallback_profile,
            self.tls_version,
        )

        def select_certificate(
            tls_socket: ssl.SSLSocket,
            server_name: str | None,
            initial_context: ssl.SSLContext,
        ) -> int | None:
            del initial_context
            if server_name is None or server_name.casefold() == "localhost":
                return None
            profile = next(
                (
                    candidate
                    for candidate in self.certificate_files
                    if BROKER_SNI_NAMES[candidate].casefold() == server_name.casefold()
                ),
                None,
            )
            if profile is None:
                return ssl.ALERT_DESCRIPTION_UNRECOGNIZED_NAME
            files = self.certificate_files[profile]
            tls_socket.context = self.client_ca_store.create_server_ssl_context(
                files.certificate,
                files.key,
                profile,
                self.tls_version,
            )
            return None

        context.sni_callback = select_certificate
        return context

    async def _create_server_instance(
        self,
        listener_name: str,
        listener_type: ListenerType,
        address: str | None,
        port: int,
        ssl_context: ssl.SSLContext | None,
    ) -> asyncio.Server:
        """Refresh client trust before each TLS handshake, including without SNI."""
        if listener_type is not ListenerType.TCP or ssl_context is None:
            result = await super()._create_server_instance(
                listener_name,
                listener_type,
                address,
                port,
                ssl_context,
            )
            if not isinstance(result, asyncio.Server):
                raise TypeError("The MQTT demo broker supports TCP listeners only")
            return result

        listener = self.listeners_config[listener_name]

        async def accept_tls_client(
            reader: asyncio.StreamReader,
            writer: asyncio.StreamWriter,
        ) -> None:
            peer = writer.get_extra_info("peername")
            ip_address = peer[0] if isinstance(peer, tuple) and peer else "unknown"
            try:
                context = self._create_ssl_context(listener)
                loop = asyncio.get_running_loop()
                transport = await loop.start_tls(
                    writer.transport,
                    writer._protocol,
                    context,
                    server_side=True,
                    ssl_handshake_timeout=10,
                )
                if transport is None:
                    raise ssl.SSLError("TLS transport setup failed")
                writer._transport = transport
            except (OSError, ssl.SSLError, TimeoutError) as exc:
                log_category(
                    LOGGER,
                    "SECURITY",
                    "DENIED TLS connection IP=%s reason=%s",
                    ip_address,
                    exc,
                )
                writer.close()
                try:
                    await writer.wait_closed()
                except OSError:
                    LOGGER.debug("Socket already closed after rejected TLS connection from %s", ip_address)
                return

            await self.stream_connected(reader, writer, listener_name)

        return await asyncio.start_server(
            accept_tls_client,
            address,
            port,
            reuse_address=True,
        )

    async def _handle_message_delivery(
        self,
        client_session: Session,
        handler: BrokerProtocolHandler,
        wait_deliver: asyncio.Future[Any],
    ) -> bool:
        """Accept '$aws' topics, which AMQTT's standard path rejects unconditionally."""
        app_message = wait_deliver.result()
        await self.plugins_manager.fire_event(
            BrokerEvents.MESSAGE_RECEIVED,
            client_id=client_session.client_id,
            message=app_message,
        )
        if app_message is None:
            return True
        topic = app_message.topic
        if (
            not topic
            or "#" in topic
            or "+" in topic
            or (topic.startswith("$") and not topic.startswith("$aws/"))
        ):
            log_category(LOGGER, "SECURITY", "DENIED invalid publish topic=%s", topic or "")
            return False
        permitted = await self._topic_filtering(client_session, topic=topic, action=Action.PUBLISH)
        if not permitted:
            log_category(
                LOGGER,
                "SECURITY",
                "DENIED identity=%s action=publish topic=%s",
                client_session.attributes.get("mqtts_demo_helper.identity", "unknown"),
                topic,
            )
        else:
            await self.plugins_manager.fire_event(
                BrokerEvents.MESSAGE_BROADCAST,
                client_id=client_session.client_id,
                message=app_message,
            )
            await self._broadcast_message(client_session, topic, app_message.data)
            if app_message.publish_packet and app_message.publish_packet.retain_flag:
                await self.retain_message(client_session, topic, app_message.data, app_message.qos)
        return True


class BrokerApplication:
    """Owns PKI setup and lifecycle for an AMQTT broker instance."""

    def __init__(
        self,
        client_ca: Path,
        mode: Mode | str = Mode.GENERIC,
        echo_delay: float = DEFAULT_ECHO_DELAY_SECONDS,
        host: str = BROKER_HOST,
        port: int | None = None,
        pki_dir: Path = BROKER_PKI_DIR,
        rsa_key_size: int = 2048,
        ec_curve: str = "secp256r1",
        tls_profile: TLSProfile | str | None = TLSProfile.RSA,
        tls_version: str | None = None,
    ) -> None:
        if echo_delay < 0:
            raise ValueError("Echo delay must be zero or greater")
        self.client_ca = client_ca
        self.mode = Mode(mode)
        self.echo_delay = echo_delay
        self.host = host
        self.pki_dir = pki_dir
        self.rsa_key_size = rsa_key_size
        self.ec_curve = ec_curve
        self.tls_version = tls_version
        profile = validate_tls_policy(tls_profile or TLSProfile.RSA)
        self.enabled_profiles = (profile,)
        self.port = port if port is not None else BROKER_PORTS[profile.value]
        self.certificate_files: CertificateFiles | None = None
        self.certificate_files_by_profile: dict[TLSProfile, CertificateFiles] = {}
        self.broker: DemoBroker | None = None

    def prepare(self) -> None:
        """Generate/reuse broker identity and validate the supplied client CA path."""
        if not self.client_ca.exists():
            self.client_ca.mkdir(parents=True, exist_ok=True)
        ClientCAStore(self.client_ca).scan()
        self.certificate_files_by_profile = ensure_broker_pki_set(
            self.pki_dir,
            self.rsa_key_size,
            self.ec_curve,
            self.enabled_profiles,
        )
        self.certificate_files = self.certificate_files_by_profile[self.enabled_profiles[0]]

    def startup_information(self, *, supervised: bool = False) -> str:
        """Return the operator-facing broker configuration."""
        if self.certificate_files is None:
            raise RuntimeError("Broker PKI has not been prepared")
        identities = []
        for profile in self.enabled_profiles:
            version = self.tls_version or ("1.3" if profile is TLSProfile.PQC else "1.2")
            sni = BROKER_SNI_NAMES[profile]
            if supervised:
                identities.append(f"SNI: {sni}")
            else:
                identity = format_tls_profile(
                    profile, self.rsa_key_size, self.ec_curve, version, self.port
                )
                identities.append(f"TLS Profile: {identity} (SNI: {sni})")
        return (
            "Demo MQTT Broker\n"
            f"Mode: {self.mode.value}\n"
            f"Echo Delay: {self.echo_delay:g} seconds\n"
            + "\n".join(identities)
        )

    async def start(self) -> None:
        """Start listening on the configured TLS port."""
        self.prepare()
        if not self.certificate_files_by_profile:
            raise RuntimeError("Broker identities have not been prepared")
        default_profile = self.enabled_profiles[0]
        default_files = self.certificate_files_by_profile[default_profile]
        config: dict[str, Any] = {
            "listeners": {
                "default": {
                    "type": "tcp",
                    "bind": f"{self.host}:{self.port}",
                    "ssl": True,
                    "certfile": str(default_files.certificate),
                    "keyfile": str(default_files.key),
                }
            },
            "plugins": {
                "mqtts_demo_helper.auth.CertificateAuthPlugin": {},
                "mqtts_demo_helper.auth.DeviceTopicAuthorizationPlugin": {"mode": self.mode.value},
                "mqtts_demo_helper.echo.BrokerEventPlugin": {
                    "mode": self.mode.value,
                    "echo_delay": self.echo_delay,
                },
            },
        }
        self.broker = DemoBroker(
            config,
            ClientCAStore(self.client_ca),
            self.certificate_files_by_profile,
            self.tls_version,
        )
        await self.broker.start()
        log_category(LOGGER, "INFO", "Broker listening on %s:%s", self.host, self.port)

    async def stop(self) -> None:
        """Gracefully shut down the broker and pending echo tasks."""
        if self.broker is not None:
            await self.broker.shutdown()
            self.broker = None

    async def serve_forever(self) -> None:
        """Run until cancelled by the CLI or its caller."""
        if self.broker is None:
            await self.start()
        try:
            await asyncio.Event().wait()
        finally:
            await self.stop()
