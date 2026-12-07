"""
Client configuration for a22a.

This module provides configuration classes for OAuth2/OIDC client settings.
"""

import os
from dataclasses import dataclass, field
from typing import Callable, List, Optional, Sequence
from .security_config import SecurityConfig
from .trust_config import TrustedIssuer, DEFAULT_ALGORITHMS

# Token endpoint client authentication methods (IANA OAuth Token Endpoint
# Authentication Methods registry; RFC 7591 section 2, RFC 8705 section 2).
TOKEN_ENDPOINT_AUTH_METHODS = (
    'client_secret_post',
    'client_secret_basic',
    'private_key_jwt',
    'tls_client_auth',
    'self_signed_tls_client_auth',
)


@dataclass
class ClientConfig:
    """Configuration for OAuth2/OIDC client."""

    # Identity Provider settings
    idp_name: str = ""
    idp_endpoint: str = ""
    client_id: str = ""
    client_secret: str = ""
    scope: Optional[str] = None

    # Client authentication at the token endpoint
    token_endpoint_auth_method: str = "client_secret_post"
    private_key: Optional[str] = None  # PEM private key signing private_key_jwt assertions
    private_key_id: Optional[str] = None  # 'kid' header of private_key_jwt assertions
    private_key_algorithm: str = "RS256"
    # Returns an externally issued client assertion (RFC 7523 section 2.2), such as a
    # workload identity token, used for private_key_jwt in place of a locally signed one
    client_assertion_provider: Optional[Callable[[], str]] = None
    tls_client_cert: Optional[str] = None  # Path to the client certificate for mTLS (RFC 8705)
    tls_client_key: Optional[str] = None  # Path to the client certificate's private key

    # Issuers trusted in addition to the client's own IdP
    trusted_issuers: List[TrustedIssuer] = field(default_factory=list)

    # HTTP settings
    timeout: int = 30
    cert_chain: Optional[str] = None
    
    # JWKS settings
    jwks_cache_ttl: int = 3600
    
    # Security settings
    security: SecurityConfig = field(default_factory=SecurityConfig)
    
    # Environment-based overrides
    def __post_init__(self):
        """Apply environment variable overrides after initialization."""
        if os.getenv("A22A_TIMEOUT"):
            self.timeout = int(os.getenv("A22A_TIMEOUT"))
        
        if os.getenv("A22A_JWKS_CACHE_TTL"):
            self.jwks_cache_ttl = int(os.getenv("A22A_JWKS_CACHE_TTL"))
        
        if os.getenv("A22A_CERT_CHAIN"):
            self.cert_chain = os.getenv("A22A_CERT_CHAIN")
        
        # Only override idp_endpoint if it's not already set (allows tests to use their own endpoints)
        if os.getenv("A22A_IDP_BASE_URL") and not self.idp_endpoint:
            self.idp_endpoint = os.getenv("A22A_IDP_BASE_URL").rstrip('/')


class ClientBuilder:
    """Builder pattern for creating ClientConfig instances."""
    
    def __init__(self):
        self.config = ClientConfig()
    
    def with_idp(self, name: str, endpoint: str) -> 'ClientBuilder':
        """Set Identity Provider configuration."""
        self.config.idp_name = name
        self.config.idp_endpoint = endpoint.rstrip('/')
        return self
    
    def with_credentials(self, client_id: str, client_secret: str) -> 'ClientBuilder':
        """Set OAuth2 credentials."""
        self.config.client_id = client_id
        self.config.client_secret = client_secret
        return self
    
    def with_scope(self, scope: str) -> 'ClientBuilder':
        """Set OAuth2 scope."""
        self.config.scope = scope
        return self
    
    def with_timeout(self, timeout: int) -> 'ClientBuilder':
        """Set HTTP timeout."""
        self.config.timeout = timeout
        return self
    
    def with_jwks_cache_ttl(self, ttl: int) -> 'ClientBuilder':
        """Set JWKS cache TTL."""
        self.config.jwks_cache_ttl = ttl
        return self
    
    def with_cert_chain(self, cert_chain: str) -> 'ClientBuilder':
        """Set certificate chain path."""
        self.config.cert_chain = cert_chain
        return self
    
    def with_security(self, security_config: SecurityConfig) -> 'ClientBuilder':
        """Set security configuration."""
        self.config.security = security_config
        return self

    def with_client_secret_basic(self) -> 'ClientBuilder':
        """Send the client secret in an HTTP Basic header (RFC 6749 section 2.3.1)."""
        self.config.token_endpoint_auth_method = 'client_secret_basic'
        return self

    def with_private_key_jwt(self, private_key: str, key_id: Optional[str] = None,
                             algorithm: str = "RS256") -> 'ClientBuilder':
        """Authenticate with a JWT signed by the client's private key (RFC 7523 section 2.2)."""
        self.config.token_endpoint_auth_method = 'private_key_jwt'
        self.config.private_key = private_key
        self.config.private_key_id = key_id
        self.config.private_key_algorithm = algorithm
        return self

    def with_client_assertion_provider(self, provider: Callable[[], str]) -> 'ClientBuilder':
        """Authenticate with an externally issued client assertion, such as a workload identity token."""
        self.config.token_endpoint_auth_method = 'private_key_jwt'
        self.config.client_assertion_provider = provider
        return self

    def with_mtls(self, cert_path: str, key_path: str, self_signed: bool = False) -> 'ClientBuilder':
        """Authenticate with a TLS client certificate (RFC 8705 section 2)."""
        self.config.token_endpoint_auth_method = (
            'self_signed_tls_client_auth' if self_signed else 'tls_client_auth'
        )
        self.config.tls_client_cert = cert_path
        self.config.tls_client_key = key_path
        return self

    def with_trusted_issuer(self, issuer: str, jwks_uri: Optional[str] = None,
                            algorithms: Sequence[str] = DEFAULT_ALGORITHMS) -> 'ClientBuilder':
        """Accept tokens from an issuer other than the client's own IdP, such as a partner IdP."""
        self.config.trusted_issuers.append(TrustedIssuer(issuer, jwks_uri, tuple(algorithms)))
        return self

    def build(self) -> ClientConfig:
        """Build and return the ClientConfig instance."""
        return self.config 