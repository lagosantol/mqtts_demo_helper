# Copyright 2026 Avnet, Inc.
# SPDX-License-Identifier: Apache-2.0
"""Tests for console logging categories and operator information."""

import logging
import subprocess
import sys

from mqtts_demo_helper.logging_utils import InformationFilter, log_category, log_information


def test_uncategorized_info_becomes_debug_and_respects_root_level(monkeypatch):
    root = logging.getLogger()
    record = logging.LogRecord("amqtt", logging.INFO, __file__, 1, "message", (), None)
    filter_ = InformationFilter()
    monkeypatch.setattr(root, "level", logging.INFO)
    assert filter_.filter(record) is False
    assert record.levelno == logging.INFO
    monkeypatch.setattr(root, "level", logging.DEBUG)
    filtered = filter_.filter(record)
    assert isinstance(filtered, logging.LogRecord)
    assert (filtered.levelno, filtered.levelname) == (logging.DEBUG, "DEBUG")
    assert record.levelno == logging.INFO


def test_operator_info_and_application_categories_are_preserved(caplog):
    logger = logging.getLogger("test_logging")
    with caplog.at_level(logging.DEBUG):
        log_information(logger, "First line\n\nSecond line")
        log_category(logger, "INFO", "Old info")
        log_category(logger, "SECURITY", "Security event")
        log_category(logger, "ERROR", "Error event")
    assert [(record.getMessage(), record.levelno, record.category) for record in caplog.records] == [
        ("First line", logging.INFO, "INFO"),
        ("Second line", logging.INFO, "INFO"),
        ("Old info", logging.DEBUG, "DEBUG"),
        ("Security event", logging.INFO, "SECURITY"),
        ("Error event", logging.ERROR, "ERROR"),
    ]


def test_console_output_filters_old_info_but_keeps_operator_and_security():
    code = """
import logging
from mqtts_demo_helper.logging_utils import configure_logging, log_category, log_information
configure_logging()
logger = logging.getLogger("test")
logger.info("library info")
log_category(logger, "INFO", "application info")
log_category(logger, "SECURITY", "security event")
log_information(logger, "startup one\\nstartup two")
"""
    result = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=False)
    assert result.returncode == 0, result.stderr
    assert "library info" not in result.stdout
    assert "application info" not in result.stdout
    assert "[SECURITY]" in result.stdout
    for line in ("startup one", "startup two"):
        assert any("[INFO]" in output and line in output for output in result.stdout.splitlines())
