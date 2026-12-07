"""
Trusted issuer configuration for a22a.

This module defines the issuers whose tokens a22a accepts in addition to the
client's own identity provider (IdP). One entry per issuer covers agents under
a single IdP; several entries cover agents under IdP trust agreements.
"""

from dataclasses import dataclass
from typing import Optional, Tuple
from urllib.parse import urlparse

# Asymmetric signature algorithms accepted by default (RFC 7518 section 3.1).
DEFAULT_ALGORITHMS: Tuple[str, ...] = ('RS256', 'ES256', 'ES384', 'ES512')


@dataclass(frozen=True)
class TrustedIssuer:
    """
    One issuer whose tokens are accepted, with the keys and algorithms allowed for it.

    Read by IssuerTrustStore when a token's 'iss' claim names this issuer.

    Attributes:
        issuer: Issuer identifier, compared to the token's 'iss' claim by exact
            string match (OpenID Connect Core 1.0 section 3.1.3.7, step 2).
        jwks_uri: URL of the issuer's JWKS. When None, it is read from the
            issuer's discovery document.
        algorithms: Signature algorithms accepted for this issuer's tokens.
    """

    issuer: str
    jwks_uri: Optional[str] = None
    algorithms: Tuple[str, ...] = DEFAULT_ALGORITHMS

    def __post_init__(self):
        """Reject entries that would weaken validation; runs when the entry is created."""
        if urlparse(self.issuer).scheme != 'https':
            # Issuer identifiers are https URLs (RFC 8414 section 2).
            raise ValueError(f"Trusted issuer must be an https URL: {self.issuer}")
        if self.jwks_uri is not None and urlparse(self.jwks_uri).scheme != 'https':
            raise ValueError(f"JWKS URI must be an https URL: {self.jwks_uri}")
        if not self.algorithms:
            raise ValueError("Trusted issuer must allow at least one algorithm")
        for algorithm in self.algorithms:
            # Only asymmetric algorithms: 'none' and HMAC (HS*) would let a key
            # holder other than the issuer produce valid tokens.
            if algorithm == 'none' or algorithm.startswith('HS'):
                raise ValueError(f"Algorithm not allowed for a trusted issuer: {algorithm}")
        object.__setattr__(self, 'algorithms', tuple(self.algorithms))
