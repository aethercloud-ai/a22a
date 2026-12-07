"""
Security module for a22a.

This module provides security components and framework for authentication and validation.
"""

import os

from .authenticator import CryptographicAuthenticator, SecureTokenValidator
from .framework import SecurityFramework

# Environment variable for disabling security features
A22A_DISABLE_SECURITY = os.getenv("A22A_DISABLE_SECURITY", "false").lower() == "true"

__all__ = [
    'CryptographicAuthenticator',
    'SecureTokenValidator',
    'SecurityFramework',
    'A22A_DISABLE_SECURITY'
]
