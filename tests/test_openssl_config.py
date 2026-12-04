# Copyright 2026 Avnet, Inc.
# SPDX-License-Identifier: Apache-2.0
"""Verify the strict ML-KEM key-share policy on the TLS wire."""

import socket
import ssl
import threading

import pytest


def _read_exact(sock: socket.socket, length: int) -> bytes:
    chunks = bytearray()
    while len(chunks) < length:
        chunk = sock.recv(length - len(chunks))
        if not chunk:
            raise AssertionError("TLS peer closed before sending a complete ClientHello")
        chunks.extend(chunk)
    return bytes(chunks)


def _client_hello(sock: socket.socket) -> bytes:
    handshake = bytearray()
    while len(handshake) < 4:
        header = _read_exact(sock, 5)
        if header[0] != 22:
            raise AssertionError("TLS peer did not send a handshake record")
        record_length = int.from_bytes(header[3:5], "big")
        handshake.extend(_read_exact(sock, record_length))

    handshake_length = int.from_bytes(handshake[1:4], "big")
    while len(handshake) < 4 + handshake_length:
        header = _read_exact(sock, 5)
        if header[0] != 22:
            raise AssertionError("ClientHello spans a non-handshake TLS record")
        record_length = int.from_bytes(header[3:5], "big")
        handshake.extend(_read_exact(sock, record_length))

    if handshake[0] != 1:
        raise AssertionError("TLS peer did not send a ClientHello")
    body = memoryview(handshake)[4 : 4 + handshake_length]
    offset = 2 + 32
    session_id_length = body[offset]
    offset += 1 + session_id_length
    cipher_suites_length = int.from_bytes(body[offset : offset + 2], "big")
    offset += 2 + cipher_suites_length
    compression_length = body[offset]
    offset += 1 + compression_length
    extensions_length = int.from_bytes(body[offset : offset + 2], "big")
    offset += 2
    extensions_end = offset + extensions_length
    while offset + 4 <= extensions_end:
        extension_type = int.from_bytes(body[offset : offset + 2], "big")
        extension_length = int.from_bytes(body[offset + 2 : offset + 4], "big")
        extension = body[offset + 4 : offset + 4 + extension_length]
        if extension_type == 10:
            groups_length = int.from_bytes(extension[:2], "big")
            return bytes(extension[2 : 2 + groups_length])
        offset += 4 + extension_length
    raise AssertionError("ClientHello has no supported_groups extension")


@pytest.mark.pqc
def test_client_offers_only_mlkem768():
    from mqtts_demo_helper import TLS_POLICY

    if TLS_POLICY != "pqc":
        pytest.skip("MLKEM768 test requires the isolated PQC OpenSSL policy")
    if ssl.OPENSSL_VERSION_INFO < (3, 5, 0):
        pytest.skip("MLKEM768 requires OpenSSL 3.5 or newer")
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    host, port = listener.getsockname()
    failures: list[BaseException] = []

    def connect() -> None:
        try:
            context = ssl.create_default_context()
            context.minimum_version = ssl.TLSVersion.TLSv1_3
            with socket.create_connection((host, port), timeout=5) as raw:
                try:
                    context.wrap_socket(raw, server_hostname="localhost")
                except (OSError, ssl.SSLError):
                    pass
        except Exception as exc:
            failures.append(exc)

    thread = threading.Thread(target=connect)
    thread.start()
    try:
        accepted, _ = listener.accept()
        with accepted:
            offered_groups = _client_hello(accepted)
    finally:
        listener.close()
        thread.join(timeout=5)

    assert not thread.is_alive()
    assert not failures
    assert offered_groups == (513).to_bytes(2, "big")


def test_classical_client_does_not_offer_post_quantum_groups():
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    host, port = listener.getsockname()
    failures: list[BaseException] = []

    def connect() -> None:
        try:
            context = ssl.create_default_context()
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            context.maximum_version = ssl.TLSVersion.TLSv1_2
            with socket.create_connection((host, port), timeout=5) as raw:
                try:
                    context.wrap_socket(raw, server_hostname="localhost")
                except (OSError, ssl.SSLError):
                    pass
        except Exception as exc:
            failures.append(exc)

    thread = threading.Thread(target=connect)
    thread.start()
    try:
        accepted, _ = listener.accept()
        with accepted:
            offered_groups = _client_hello(accepted)
    finally:
        listener.close()
        thread.join(timeout=5)

    assert not thread.is_alive()
    assert not failures
    groups = {
        int.from_bytes(offered_groups[index : index + 2], "big")
        for index in range(0, len(offered_groups), 2)
    }
    assert groups == {23, 24, 29}
