"""Unified flow-based logging configuration for OGK server and agent."""

from __future__ import annotations

import logging
import sys


def get_logger(name: str, level: int = logging.INFO) -> logging.Logger:
    """Return a logger configured to emit UTC-friendly structured console lines."""
    logger = logging.getLogger(name)
    if not logger.handlers:
        handler = logging.StreamHandler(sys.stdout)
        formatter = logging.Formatter(
            "%(asctime)s %(levelname)s %(message)s",
            datefmt="%Y-%m-%dT%H:%M:%SZ",
        )
        handler.setFormatter(formatter)
        logger.addHandler(handler)
    logger.setLevel(level)
    return logger


def log_flow(
    logger: logging.Logger,
    flow: int,
    component: str,
    message: str,
    level: int = logging.INFO,
) -> None:
    """Log an event with the team convention `[L<flow>][agent|server|web] msg`."""
    padded = f"{component:<6}"
    logger.log(level, "[L%d][%s] %s", flow, padded, message)
