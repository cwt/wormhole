#!/usr/bin/env python3
"""
pytest configuration file for Wormhole tests.
"""

import pytest
import sys
from pathlib import Path

# Add the project root to the path so we can import wormhole modules
project_root = Path(__file__).parent
sys.path.insert(0, str(project_root))


@pytest.fixture(autouse=True)
def clean_nonce_state():
    """Clear nonce tracking and global state between tests to prevent cross-test pollution."""
    from wormhole.authentication import _ISSUED_NONCES, _USED_NONCES
    from wormhole.tor import clear_active_endpoint
    from wormhole.handler import DNS_CACHE
    from wormhole.server import _ACTIVE_CONNECTIONS
    from wormhole.safeguards import (
        AD_BLOCK_SET,
        ALLOW_LIST_SET,
        BLOCK_LIST_SET,
        DEFAULT_ALLOWLIST,
    )

    _ISSUED_NONCES.clear()
    _USED_NONCES.clear()
    clear_active_endpoint()
    DNS_CACHE.clear()
    _ACTIVE_CONNECTIONS.clear()
    AD_BLOCK_SET.clear()
    BLOCK_LIST_SET.clear()
    ALLOW_LIST_SET.clear()
    ALLOW_LIST_SET.update(DEFAULT_ALLOWLIST)
    yield
    clear_active_endpoint()
    AD_BLOCK_SET.clear()
    BLOCK_LIST_SET.clear()
    ALLOW_LIST_SET.clear()
    ALLOW_LIST_SET.update(DEFAULT_ALLOWLIST)
