"""
Issuer trust store for a22a.

This module selects the trusted issuer named by a token's 'iss' claim and
supplies that issuer's JWKS, so tokens from several identity providers (IdPs)
are validated each against its own keys. OAuth2OIDCClient.validate_token calls
it for tokens not issued by the client's own IdP.
"""

import logging
import time
from typing import Dict, Iterable, Optional, Tuple

import jwt

from ..config.trust_config import TrustedIssuer
from ..utils.exceptions import SecurityError, OAuth2OIDCError

logger = logging.getLogger(__name__)


def read_unverified_issuer(token: str) -> str:
    """
    Return the 'iss' claim of a token without verifying its signature.

    Used only to select the issuer whose keys then verify the token; the claim
    is verified again by the signature check.
    """
    try:
        payload = jwt.decode(token, options={'verify_signature': False})
    except jwt.InvalidTokenError as e:
        raise OAuth2OIDCError(f"Invalid token format: {e}")
    issuer = payload.get('iss')
    if not isinstance(issuer, str) or not issuer:
        raise SecurityError("Token missing required 'iss' (issuer) claim")
    return issuer


class IssuerTrustStore:
    """
    Trusted issuers and a per-issuer JWKS cache.

    Keys are cached per issuer, so a key ID published by one issuer never
    matches a token from another.
    """

    def __init__(self, issuers: Iterable[TrustedIssuer], http_client, jwks_cache_ttl: int = 3600, security=None):
        """
        Build the store from configured issuers.

        Args:
            issuers: Trusted issuers; each issuer identifier appears once.
            http_client: SecureHTTPClient used for discovery and JWKS requests.
            jwks_cache_ttl: Seconds a fetched JWKS stays cached.
            security: SecurityFramework applied to fetched URLs and keys, or None.
        """
        self._issuers: Dict[str, TrustedIssuer] = {}
        for entry in issuers:
            if entry.issuer in self._issuers:
                raise ValueError(f"Trusted issuer configured twice: {entry.issuer}")
            self._issuers[entry.issuer] = entry
        self._http_client = http_client
        self._jwks_cache_ttl = jwks_cache_ttl
        self._security = security
        self._jwks_cache: Dict[str, Tuple[Dict, float]] = {}

    def get(self, issuer: str) -> Optional[TrustedIssuer]:
        """Return the entry for an issuer identifier, or None when it is not trusted."""
        return self._issuers.get(issuer)

    def issuers(self) -> Tuple[str, ...]:
        """Return the trusted issuer identifiers."""
        return tuple(self._issuers)

    def get_jwks(self, issuer: str) -> Dict:
        """
        Return the JWKS of a trusted issuer, from cache while it is fresh.

        Raises:
            SecurityError: If the issuer is not trusted or its JWKS is malformed.
            OAuth2OIDCError: If discovery or JWKS retrieval fails.
        """
        entry = self._issuers.get(issuer)
        if entry is None:
            raise SecurityError(f"Untrusted token issuer: {issuer}")
        cached = self._jwks_cache.get(issuer)
        if cached and time.time() < cached[1] + self._jwks_cache_ttl:
            return cached[0]
        jwks_uri = entry.jwks_uri or self._discover_jwks_uri(entry)
        jwks = self._fetch_json(jwks_uri, "JWKS retrieval")
        self._check_jwks(jwks)
        self._jwks_cache[issuer] = (jwks, time.time())
        logger.info(f"Retrieved JWKS for trusted issuer {issuer}")
        return jwks

    def _discover_jwks_uri(self, entry: TrustedIssuer) -> str:
        """
        Read jwks_uri from the issuer's OpenID Connect discovery document.

        The document's 'issuer' must equal the configured issuer
        (OpenID Connect Discovery 1.0 section 4.3), which keeps one IdP's
        document from supplying keys for another.
        """
        well_known_url = f"{entry.issuer.rstrip('/')}/.well-known/openid-configuration"
        metadata = self._fetch_json(well_known_url, "OIDC discovery")
        if metadata.get('issuer') != entry.issuer:
            raise SecurityError(
                f"Discovery document issuer does not match trusted issuer: {entry.issuer}"
            )
        jwks_uri = metadata.get('jwks_uri')
        if not jwks_uri:
            raise OAuth2OIDCError(f"JWKS URI not found in discovery document of {entry.issuer}")
        return jwks_uri

    def _fetch_json(self, url: str, purpose: str) -> Dict:
        """Fetch a JSON document over the secure HTTP client, applying security limits when enabled."""
        if self._security is not None:
            url = self._security.sanitizer.sanitize_url(url)
        response = self._http_client.get(url)
        if self._security is not None:
            response = self._security.resource_limiter.limit_response_size(response)
        if response.status_code != 200:
            raise OAuth2OIDCError(f"{purpose} failed: {response.status_code}")
        try:
            return response.json()
        except ValueError as e:
            raise OAuth2OIDCError(f"{purpose} returned invalid JSON: {e}")

    def _check_jwks(self, jwks: Dict) -> None:
        """Reject a JWKS without a non-empty 'keys' array or with a malformed key."""
        if not isinstance(jwks, dict) or not isinstance(jwks.get('keys'), list) or not jwks['keys']:
            raise SecurityError("Invalid JWKS structure: 'keys' must be a non-empty array")
        if self._security is not None:
            for key in jwks['keys']:
                if not self._security.injection_protector.validate_jwk_structure(key):
                    raise SecurityError("Invalid JWK structure in JWKS")
