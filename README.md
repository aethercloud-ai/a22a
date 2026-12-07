# AI Agent Authentication and Authorization (a22a)

a22a = AI Agent Authentication and Authorization (direct acronym AAAA = a22a).

a22a is a high-security Python SDK for authentication and authorization between AI agents, including agents from different vendors that run under different Identity Providers (IdPs). It implements OAuth2 and OpenID Connect (OIDC) with JWT token validation, and works with any IdP that implements OAuth2/OIDC standards.

a22a covers three deployment scenarios:

- **Agents under one IdP**: a calling agent obtains a token from the shared IdP, and the called agent validates it.
- **Agents under IdP trust agreements**: agents run under different IdPs that trust each other, and each agent accepts tokens only from the issuers it trusts.
- **Computer Use**: an agent operates a web browser, usually on behalf of a person. Agent-to-agent authentication doesn't use browser flows, but a22a supports them for this case.

a22a is at version 0.0.1. It supports the client credentials grant, with client authentication by client secret, signed JWT (`private_key_jwt`) or TLS client certificate, and validates tokens from the client's own IdP and from configured trusted issuers. It isn't yet tested against each IdP. Token exchange, identity chaining across domains, and AAuth aren't built yet; see the [Roadmap](#-roadmap). Browser and device flows aren't implemented yet.

a22a is intended to fully implement the recommendations and standards of Dick Hardt, editor of the OAuth 2.0 specification (RFC 6749) and author of the [AAuth Protocol Internet-Draft](https://datatracker.ietf.org/doc/html/draft-hardt-oauth-aauth-protocol). These recommendations are: a cryptographic identity for each agent; requests signed with HTTP Message Signatures (RFC 9421) instead of bearer tokens; explicit, verifiable delegation chains; and mission-scoped authorization, enforced at runtime, for what an agent may do. AAuth isn't a standard yet: the Internet-Draft has moved to the OpenID Foundation AAuth Working Group, where it continues as AAuth Protocol 1.0.

a22a provides significantly stronger security compared to the standard Authlib library. While Authlib offers broader OAuth/OIDC functionality, a22a delivers enterprise-grade security features that far exceed Authlib's basic security implementation.

## ✨ Features

- **OAuth2/OIDC Client Credentials Flow**: Agent authentication with a client secret (`client_secret_post`, `client_secret_basic`), a signed JWT (`private_key_jwt`, including externally issued workload identity tokens), or a TLS client certificate (`tls_client_auth`, `self_signed_tls_client_auth`)
- **Trusted Issuers**: Validates tokens from the client's own IdP and from configured trusted issuers, each against its own keys and allowed algorithms, and rejects tokens from any other issuer
- **JWT Token Validation**: Validate access tokens, ID tokens, and custom JWTs
- **Enhanced Security**: All tokens must have `exp` (expiration) claims
- **Sensitive Data Protection**: Prevents logging of sensitive JWT payload data
- **Audit Logging**: Comprehensive security event logging with data sanitization
- **JWKS (JSON Web Key Set) Support**: Automatic discovery and caching of public keys using simple dictionary storage
- **Security Documentation**: Comprehensive security guide with best practices
- **Standards-Based IdPs**: Works with any IdP implementing OAuth2/OIDC standards
- **Comprehensive Error Handling**: Detailed error messages and logging
- **Caching**: Intelligent caching of tokens and JWKS for performance
- **Standalone Functions**: Utility functions for specific use cases

## 🔒 a22a vs. Authlib

| Library | Strengths | Weaknesses |
|--------------|-----------------|-----------------|
| **a22a** | Enterprise-grade security, comprehensive protection | Narrow scope (OAuth2/OIDC client only) |
| **Authlib** | Standard OAuth/OIDC implementation | Limited security features, no advanced protection |

### 🎯 Security Comparison

| Security Feature | a22a | Authlib |
|------------------|-----------|---------|
| **Transport Security** | ✅ TLS 1.3 preferred, TLS 1.2 fallback | ⚠️ Standard HTTPS |
| **Input Validation** | ✅ Comprehensive sanitization, SSRF protection | ⚠️ Basic JWT validation |
| **Error Handling** | ✅ Secure error handler, no info disclosure | ⚠️ Standard exception handling |
| **Rate Limiting** | ✅ Built-in rate limiting, DoS protection | ❌ No rate limiting |
| **Audit Logging** | ✅ Comprehensive security event logging | ❌ No audit logging |
| **Code Injection Protection** | ✅ Advanced protection, pattern detection | ❌ No protection |
| **Token Security** | ⚠️ Simple storage with TTL | ⚠️ Standard token storage |
| **Cryptographic Security** | ✅ HMAC auth, certificate validation | ⚠️ Standard JWT validation |

## 🌐 Standards Based IdPs

a22a is designed to work with any IdP that implements OAuth2/OIDC standards. Example IdPs:

| Example Identity Providers |
|----------------------------|
| [AWS](https://docs.aws.amazon.com/cognito/latest/developerguide/token-endpoint.html) |
| [Azure](https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-client-creds-grant-flow) |
| [Auth0](https://auth0.com/docs/customize/actions/explore-triggers/machine-to-machine-trigger) |
| [Authentik](https://goauthentik.io/blog/2023-09-26-machine-to-machine-communication-in-authentik/) |
| [GCP](https://developers.google.com/identity/protocols/oauth2/service-account) |
| [Okta](https://developer.okta.com/docs/guides/client-credentials/main/) |

## 🧭 Roadmap

The roadmap items are listed in build order; each item builds on the items before it.

1. **Testing against each IdP**: test a22a against each IdP listed in [Standards Based IdPs](#-standards-based-idps).
2. **Token exchange**: [OAuth 2.0 Token Exchange (RFC 8693)](https://www.rfc-editor.org/rfc/rfc8693) defines how a client trades one security token for another at an authorization server's token endpoint, with the grant type `urn:ietf:params:oauth:grant-type:token-exchange`. The request carries a `subject_token`, which represents the party on whose behalf the new token is requested, and optionally an `actor_token`, which represents the acting party. In delegation, the issued token identifies both the subject and the actor, and its `act` claim (RFC 8693 Section 4.1) records the chain of actors; in impersonation, it identifies only the subject. Planned: token exchange requests, and validation of the delegation chain in the `act` claim.
3. **Identity chaining across domains**: [OAuth Identity and Authorization Chaining Across Domains](https://datatracker.ietf.org/doc/draft-ietf-oauth-identity-chaining/), an OAuth working group Internet-Draft, combines token exchange with the JWT authorization grant of [RFC 7523](https://www.rfc-editor.org/rfc/rfc7523). An agent uses token exchange to obtain a JWT authorization grant from the authorization server of its own trust domain, then presents that grant to the authorization server of another trust domain for an access token there. This carries an agent's identity and authorization across IdP trust agreements. It requires token exchange.
4. **AAuth**: implement the AAuth recommendations listed in the introduction. Related IETF work in the [Workload Identity in Multi System Environments (WIMSE) working group](https://datatracker.ietf.org/wg/wimse/documents/) defines workload identifiers, workload credentials, and workload-to-workload authentication with HTTP Message Signatures or mutual TLS.

## 📦 Installation

### From Source

```bash
git clone https://github.com/aethercloud-ai/a22a.git
cd a22a
pip install -e .
```

### Development Installation

```bash
git clone https://github.com/aethercloud-ai/a22a.git
cd a22a
pip install -e ".[dev]"
```

## 🧪 Testing

**IMPORTANT**: All tests use mock data and do not require any external IdP endpoints or network access. Tests are designed to be completely self-contained and can be run without any environment variable configuration.

### Running Tests

The package source is under `src/a22a/`.

- pytest still reads the source folder directly. `pytest.ini` puts `src/` on the import path so tests run without an install. To have pytest test only the installed copy, remove the `pythonpath = src` line after running `pip install -e .`.
- Other ways of running tests need the install. unittest, `python tests/run_tests.py` and the example scripts need `pip install -e .` first.

```bash
# Run all tests
python -m pytest tests/

# Run specific test file
python tests/test_a22a.py
python tests/test_a22a_security.py

# Run with verbose output
python -m pytest tests/ -v
```

> **📝 Note**: Tests use mock data and simulated responses. No real IdP credentials or network access is required. All tests are designed to be completely isolated and can run in any environment.

## 🚀 Quick Start

### URL Conventions

Throughout this documentation, we use the following URL conventions:
- **`https://your-idp.example.com`** - Placeholder for your actual IdP URL (production use)
- **`https://test.issuer.com`** - Test/mock URL used in examples and tests only

### Basic Usage

```python
from a22a.core.client import OAuth2OIDCClient
from a22a.config.client_config import ClientConfig, ClientBuilder
from a22a.config.security_config import SecurityConfig, SecurityBuilder
from a22a.security import A22A_DISABLE_SECURITY

# Create security configuration
security_config = (SecurityBuilder()
                  .with_security_enabled(True)
                  .with_input_limits(max_token_length=8192)
                  .with_resource_limits(max_response_size=1024*1024)
                  .build())

# Create client configuration
# Note: https://your-idp.example.com is a placeholder - use your actual IdP URL
# In production, set A22A_IDP_BASE_URL environment variable to override
client_config = (ClientBuilder()
                .with_idp("Your Identity Provider", "https://your-idp.example.com")
                .with_credentials("your-client-id", "your-client-secret")
                .with_scope("your-required-scope")
                .with_timeout(30)
                .with_security(security_config)
                .build())

# Initialize client (security enabled by default)
client = OAuth2OIDCClient(client_config)

# Authenticate and get access token
access_token = client.authenticate()

# Validate a token
payload = client.validate_token(
    token=access_token,
    audience="your-client-id",
    issuer="https://your-idp.example.com"
)
```

## 🔧 Environment Variables

The a22a library uses several environment variables for configuration.



### Production Configuration Variables

#### Core Configuration
| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `A22A_IDP_BASE_URL` | No | None | Base URL of your Identity Provider (overrides ClientConfig.idp_endpoint in production) |
| `A22A_TIMEOUT` | No | `30` | HTTP request timeout in seconds (overrides ClientConfig.timeout) |
| `A22A_JWKS_CACHE_TTL` | No | `3600` | JWKS cache time-to-live in seconds (overrides ClientConfig.jwks_cache_ttl) |
| `A22A_CERT_CHAIN` | No | None | Path to certificate chain file (overrides ClientConfig.cert_chain) |

#### Security Configuration
| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `A22A_DISABLE_SECURITY` | No | `false` | Disable security features (set to `true` to disable) |
| `A22A_RATE_LIMIT_PER_MINUTE` | No | `3000` | Maximum requests per minute for rate limiting |
| `A22A_MIN_TLS_VERSION` | No | `TLSv1.2` | Minimum TLS version (TLSv1.2, TLSv1.3) |
| `A22A_VERIFY_SSL` | No | `true` | Enable SSL certificate verification |
| `A22A_MAX_RESPONSE_SIZE` | No | `1048576` | Maximum response size in bytes (1MB) |
| `A22A_MAX_PROCESSING_TIME` | No | `30` | Maximum processing time in seconds |
| `A22A_MAX_CONCURRENT_REQUESTS` | No | `10` | Maximum concurrent requests |
| `A22A_AUDIT_LOG_FILE` | No | `None` | Path to audit log file |
| `A22A_ENABLE_DEBUG` | No | `false` | Enable debug mode for security components |

#### Error Handling Configuration
| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `A22A_SANITIZE_ERROR_MESSAGES` | No | `true` | Sanitize error messages to prevent information disclosure |
| `A22A_LOG_ERROR_DETAILS` | No | `true` | Log detailed error information |
| `A22A_ERROR_LOG_FILE` | No | None | Path to error log file |
| `A22A_GENERATE_ERROR_IDS` | No | `true` | Generate unique error IDs for correlation |
| `A22A_REPORT_SECURITY_VIOLATIONS` | No | `true` | Report security violations to audit log |
| `A22A_NONCE_TTL` | No | `300` | Nonce time-to-live in seconds for anti-replay protection |
| `A22A_MAX_AUTH_TOKEN_AGE` | No | `300` | Maximum authentication token age in seconds |
| `GOOGLE_CLOUD_CLIENT_ID` | No* | None | Google Cloud OAuth2 client ID (for Google Cloud examples) |
| `GOOGLE_CLOUD_CLIENT_SECRET` | No* | None | Google Cloud OAuth2 client secret (for Google Cloud examples) |
| `GOOGLE_CLOUD_PROJECT` | No* | None | Google Cloud project ID (for Google Cloud examples) |
| `GOOGLE_APPLICATION_CREDENTIALS` | No* | None | Path to Google Cloud service account key file |
| `PYTHONPATH` | No | None | Python module search path (for troubleshooting) |

*Required only when running Google Cloud IAM examples.

### Environment Variable Override Behavior

**Important**: Environment variables **override** values set in configuration objects. This allows for flexible deployment configuration without code changes.

**Override Priority** (highest to lowest):
1. **Environment Variables** (highest priority)
2. Explicit constructor parameters
3. Default values (lowest priority)

**Example**:
```python
# Even if you specify a URL in code...
# Note: https://hardcoded.example.com is a placeholder URL for documentation
client_config = ClientBuilder().with_idp("My IdP", "https://hardcoded.example.com").build()

# The environment variable will override it in production
# export A22A_IDP_BASE_URL="https://production.idp.com"
# Result: client will use https://production.idp.com (not the hardcoded URL)
```

### Environment Variable Usage

**For Production Applications**:
- Use `A22A_*` variables for configuration
- Set `A22A_IDP_BASE_URL` to override IdP endpoints
- Configure security, timeouts, and logging variables as needed

**For Testing**:
- Tests use mock data and do not require any environment variables
- All tests are completely self-contained and isolated
- No external IdP endpoints or network access required

### Environment Variable Validation

**Type Conversion**: Environment variables are automatically converted to appropriate types:
- **Integer variables** (timeouts, cache TTL, limits): Invalid values will raise `ValueError`
- **Boolean variables** (security flags): Accepts `"true"`/`"false"` (case-insensitive)
- **String variables** (URLs, file paths): Used as-is after basic validation

**Error Handling**: If an environment variable has an invalid value:
```python
# This will raise ValueError if A22A_TIMEOUT is not a valid integer
export A22A_TIMEOUT="invalid"
client_config = ClientBuilder().with_timeout(30).build()  # Fails during __post_init__()
```

**Best Practices**:
- Test environment variable values before deployment
- Use string values for numeric settings (e.g., `"30"` not `30`)
- Verify boolean settings use `"true"` or `"false"` strings

### Security Configuration

```bash
# Disable security features (not recommended for production)
export A22A_DISABLE_SECURITY=true

# Configure rate limiting
export A22A_RATE_LIMIT_PER_MINUTE=5000

# Configure TLS settings
export A22A_MIN_TLS_VERSION=TLSv1.3
export A22A_VERIFY_SSL=true

# Configure resource limits
export A22A_MAX_RESPONSE_SIZE=1048576  # 1MB
export A22A_MAX_PROCESSING_TIME=30     # 30 seconds
export A22A_MAX_CONCURRENT_REQUESTS=10 # 10 concurrent

# Configure audit logging
export A22A_AUDIT_LOG_FILE=/var/log/security.log
export A22A_ENABLE_DEBUG=false
```

### Google Cloud Configuration

```bash
# Required for Google Cloud IAM examples
export GOOGLE_CLOUD_CLIENT_ID="your-client-id"
export GOOGLE_CLOUD_CLIENT_SECRET="your-client-secret"
export GOOGLE_CLOUD_PROJECT="your-project-id"
export GOOGLE_APPLICATION_CREDENTIALS="path/to/service-account-key.json"
```

### Troubleshooting

```bash
# Add current directory to Python path (if import errors occur)
export PYTHONPATH="${PYTHONPATH}:$(pwd)"
```

## 📚 API Reference

### Configuration Classes

#### ClientConfig Class

Configuration class for OAuth2/OIDC client settings.

**Environment Variable Override**: After initialization, `ClientConfig` automatically checks for environment variables and overrides any matching configuration values. This happens in the `__post_init__()` method.

```python
from a22a.config import ClientConfig, TrustedIssuer

config = ClientConfig(
    idp_name="Your Identity Provider",
    idp_endpoint="https://your-idp.example.com",  # Overridden by A22A_IDP_BASE_URL if set
    client_id="your-client-id",
    client_secret="your-client-secret",
    scope="your-required-scope",
    timeout=30,  # Overridden by A22A_TIMEOUT if set
    jwks_cache_ttl=3600,  # Overridden by A22A_JWKS_CACHE_TTL if set
    cert_chain="/path/to/certificate-chain.pem",  # Overridden by A22A_CERT_CHAIN if set
    token_endpoint_auth_method="client_secret_post",  # See "Client authentication methods"
    trusted_issuers=[TrustedIssuer("https://partner-idp.example.com")]  # See "Trusted issuers"
)
# Environment variables are automatically applied after initialization
```

#### SecurityConfig Class

Configuration class for security settings.

**Environment Variable Override**: Like `ClientConfig`, `SecurityConfig` automatically applies environment variable overrides in `__post_init__()`.

```python
from a22a.config.security_config import SecurityConfig

security_config = SecurityConfig(
    enable_security=True,  # Overridden by A22A_DISABLE_SECURITY (inverted logic)
    max_token_length=8192,
    max_url_length=2048,
    max_response_size=1024*1024,  # Overridden by A22A_MAX_RESPONSE_SIZE
    max_processing_time=30,  # Overridden by A22A_MAX_PROCESSING_TIME
    max_concurrent_requests=10,  # Overridden by A22A_MAX_CONCURRENT_REQUESTS
    rate_limit_per_minute=3000,  # Overridden by A22A_RATE_LIMIT_PER_MINUTE
    audit_log_file="/var/log/security.log",  # Overridden by A22A_AUDIT_LOG_FILE
    enable_debug=False,  # Overridden by A22A_ENABLE_DEBUG
    min_tls_version="TLSv1.2",  # Overridden by A22A_MIN_TLS_VERSION
    verify_ssl=True  # Overridden by A22A_VERIFY_SSL
)
# Environment variables are automatically applied after initialization
```

#### ErrorConfig Class

Configuration class for error handling settings.

**Environment Variable Override**: `ErrorConfig` also supports environment variable overrides in `__post_init__()`.

```python
from a22a.config.error_config import ErrorConfig

error_config = ErrorConfig(
    enable_debug=False,  # Overridden by A22A_ENABLE_DEBUG
    sanitize_error_messages=True,  # Overridden by A22A_SANITIZE_ERROR_MESSAGES
    log_error_details=True,  # Overridden by A22A_LOG_ERROR_DETAILS
    error_log_file="/var/log/errors.log",  # Overridden by A22A_ERROR_LOG_FILE
    generate_error_ids=True,  # Overridden by A22A_GENERATE_ERROR_IDS
    report_security_violations=True  # Overridden by A22A_REPORT_SECURITY_VIOLATIONS
)
# Environment variables are automatically applied after initialization
```

### Builder Pattern Classes

#### ClientBuilder Class

Builder pattern for creating ClientConfig instances.

```python
from a22a.config.client_config import ClientBuilder

# Environment variables can override any of these settings  
# Note: https://your-idp.example.com is a placeholder - use your actual IdP URL
client_config = (ClientBuilder()
    .with_idp("Your Identity Provider", "https://your-idp.example.com")  # Can be overridden by A22A_IDP_BASE_URL
    .with_credentials("your-client-id", "your-client-secret")
    .with_scope("your-required-scope")
    .with_timeout(30)  # Can be overridden by A22A_TIMEOUT
    .with_jwks_cache_ttl(3600)  # Can be overridden by A22A_JWKS_CACHE_TTL
    .with_cert_chain("/path/to/certificate-chain.pem")  # Can be overridden by A22A_CERT_CHAIN
    .with_security(security_config)
    .with_trusted_issuer("https://partner-idp.example.com")  # Accept a partner IdP's tokens
    .build())
```

#### Client authentication methods

`ClientConfig.token_endpoint_auth_method` selects how the agent authenticates to the token endpoint. Each method needs the configuration shown.

| Method | Standard | Configuration | Builder method |
|---|---|---|---|
| `client_secret_post` (default) | RFC 6749 section 2.3.1 | `client_secret` | `with_credentials` |
| `client_secret_basic` | RFC 6749 section 2.3.1 | `client_secret` | `with_client_secret_basic` |
| `private_key_jwt` | RFC 7523 section 2.2, OIDC Core section 9 | `private_key` (PEM), optional `private_key_id`, `private_key_algorithm` (default `RS256`) | `with_private_key_jwt` |
| `private_key_jwt` with an externally issued assertion, such as a workload identity token | RFC 7523 section 2.2 | `client_assertion_provider`, a callable returning the assertion | `with_client_assertion_provider` |
| `tls_client_auth`, `self_signed_tls_client_auth` | RFC 8705 section 2 | `tls_client_cert`, `tls_client_key` (file paths) | `with_mtls` |

`OAuth2OIDCClient` rejects an unknown method, or a method missing its configuration, with `ValueError` at construction.

#### Trusted issuers

`OAuth2OIDCClient.validate_token` accepts a token only when its `iss` claim names the client's own IdP (the `issuer` in its discovery document) or a configured `TrustedIssuer`. Every other issuer is rejected with `SecurityError`, and the token is verified only against the keys of the issuer it names. Configure one entry per issuer for agents under IdP trust agreements; agents under one IdP need none.

```python
from a22a.config import TrustedIssuer

TrustedIssuer(
    issuer="https://partner-idp.example.com",  # Compared to 'iss' by exact match
    jwks_uri=None,  # None reads jwks_uri from the issuer's discovery document
    algorithms=("RS256", "ES256", "ES384", "ES512")  # Asymmetric algorithms only
)
```

When `jwks_uri` is `None`, the discovery document's `issuer` must equal the configured issuer, otherwise the token is rejected.

#### SecurityBuilder Class

Builder pattern for creating SecurityConfig instances.

```python
from a22a.config.security_config import SecurityBuilder

security_config = (SecurityBuilder()
    .with_security_enabled(True)
    .with_input_limits(max_token_length=8192, max_url_length=2048, max_client_id_length=64)
    .with_resource_limits(max_response_size=1024*1024, max_processing_time=30, 
                         max_concurrent_requests=10, max_request_rate=3000)
    .with_audit_logging(audit_log_file="/var/log/security.log", enable_debug=False)
    .with_rate_limiting(rate_limit_per_minute=3000)
    .with_tls_settings(min_tls_version="TLSv1.2", verify_ssl=True)
    .build())
```

#### ErrorConfigBuilder Class

Builder pattern for creating ErrorConfig instances.

```python
from a22a.config.error_config import ErrorConfigBuilder

error_config = (ErrorConfigBuilder()
    .with_debug_enabled(False)
    .with_error_sanitization(True)
    .with_error_logging(log_details=True, error_log_file="/var/log/errors.log")
    .with_error_correlation(True)
    .with_security_reporting(True)
    .build())
```

### OAuth2OIDCClient Class

The main class for OAuth2/OIDC operations.

#### Constructor

```python
from a22a.core.client import OAuth2OIDCClient
from a22a.config.client_config import ClientConfig

client = OAuth2OIDCClient(config: ClientConfig)
```

**Parameters:**
- `config`: ClientConfig object containing all client settings

#### Methods

##### authenticate(force_refresh: bool = False, auth_token: Optional[str] = None) -> str

Authenticate using OAuth2 client credentials flow and return access token. The client authenticates to the token endpoint with the configured `token_endpoint_auth_method` (see [Client authentication methods](#client-authentication-methods)).

**Parameters:**
- `force_refresh`: Force token refresh even if cached token is still valid
- `auth_token`: Optional token checked for format before the request; it isn't sent to the IdP

**Returns:**
- Access token string

**Example:**
```python
# Get access token
access_token = client.authenticate()

# Force refresh
access_token = client.authenticate(force_refresh=True)

# With authentication token
auth_token = auth.generate_hmac_token(client.client_id)
access_token = client.authenticate(auth_token=auth_token)
```

##### get_jwks(force_refresh: bool = False) -> Dict

Retrieve JWKS (JSON Web Key Set) from the IdP.

**Parameters:**
- `force_refresh`: Force JWKS refresh even if cached

**Returns:**
- JWKS dictionary containing public keys

**Example:**
```python
jwks = client.get_jwks()
print(f"Retrieved {len(jwks.get('keys', []))} keys")
```

##### validate_token(token: str, token_type: str = 'access_token', audience: Optional[str] = None, issuer: Optional[str] = None, auth_token: Optional[str] = None) -> Dict

Validate a JWT token and return its payload. The token's `iss` claim must name the client's own IdP or a configured trusted issuer (see [Trusted issuers](#trusted-issuers)); any other issuer is rejected with `SecurityError`.

**Parameters:**
- `token`: JWT token string
- `token_type`: Type of token ('access_token', 'id_token', etc.)
- `audience`: Expected audience (aud) claim
- `issuer`: Expected issuer (iss) claim; when given, the token's `iss` must equal it
- `auth_token`: Optional authentication token for additional security

**Returns:**
- Token payload as dictionary

**Example:**
```python
payload = client.validate_token(
    token=access_token,
    audience="your-client-id",
    issuer="https://your-idp.example.com"
)
print(f"Token subject: {payload.get('sub')}")
```

##### validate_multiple_tokens(tokens: List[Dict], audience: Optional[str] = None, issuer: Optional[str] = None) -> List[Dict]

Validate multiple JWT tokens and return their payloads.

**Parameters:**
- `tokens`: List of token dictionaries with 'token' and 'type' keys
- `audience`: Expected audience (aud) claim
- `issuer`: Expected issuer (iss) claim

**Returns:**
- List of validation results with 'token', 'type', 'valid', 'payload', and 'error' keys

**Note:** This method validates tokens using the client's cached JWKS. For standalone validation without client context, use `validate_multiple_token_signatures()`.

**Example:**
```python
tokens = [
    {'token': token1, 'type': 'access_token'},
    {'token': token2, 'type': 'id_token'}
]

results = client.validate_multiple_tokens(
    tokens=tokens,
    audience="your-client-id",
    issuer="https://your-idp.example.com"
)

for result in results:
    if result['valid']:
        print(f"Token valid: {result['payload'].get('sub')}")
    else:
        print(f"Token invalid: {result['error']}")
```

##### get_token_info(token: str) -> Dict

Get information about a JWT token without validation.

**Parameters:**
- `token`: JWT token string

**Returns:**
- Dictionary containing token information or error details if validation fails

**Note:** This method returns error information instead of raising exceptions for invalid tokens.

**Example:**
```python
token_info = client.get_token_info(access_token)
if token_info.get('format_valid'):
    print(f"Token expires at: {token_info['expires_at']}")
    print(f"Token issuer: {token_info['iss']}")
else:
    print(f"Token validation failed: {token_info.get('error')}")
```

### Standalone Functions

#### discover_oidc_config(idp_endpoint: str, timeout: int = 30) -> Dict

Discover OIDC configuration from an IdP endpoint.

**Parameters:**
- `idp_endpoint`: Base URL of the IdP
- `timeout`: HTTP request timeout in seconds

**Returns:**
- OIDC configuration dictionary

**Example:**
```python
from a22a.core.discovery import discover_oidc_config

config = discover_oidc_config("https://your-idp.example.com")
print(f"Token endpoint: {config.get('token_endpoint')}")
print(f"JWKS URI: {config.get('jwks_uri')}")
```

#### retrieve_jwks(jwks_uri: str, timeout: int = 30) -> Dict

Retrieve JWKS from a specified URI.

**Parameters:**
- `jwks_uri`: URI of the JWKS endpoint
- `timeout`: HTTP request timeout in seconds

**Returns:**
- JWKS dictionary

**Example:**
```python
from a22a.core.discovery import retrieve_jwks

jwks = retrieve_jwks("https://your-idp.example.com/.well-known/jwks.json")
print(f"Retrieved {len(jwks.get('keys', []))} keys")
```

#### _convert_jwk_to_pem_standalone(jwk: Dict) -> str

Convert a JWK to PEM format (internal utility function).

**Parameters:**
- `jwk`: JWK dictionary

**Returns:**
- PEM-formatted string

**Example:**
```python
from a22a.core.validation import _convert_jwk_to_pem_standalone

pem_key = _convert_jwk_to_pem_standalone(jwk_data)
```

#### validate_token_signature(token: str, jwks: Dict, audience: Optional[str] = None, issuer: Optional[str] = None) -> Dict

Validate JWT token signature using provided JWKS.

**Parameters:**
- `token`: JWT token string
- `jwks`: JWKS dictionary
- `audience`: Expected audience (aud) claim
- `issuer`: Expected issuer (iss) claim

**Returns:**
- Token payload as dictionary

**Example:**
```python
from a22a.core.validation import validate_token_signature

payload = validate_token_signature(
    token=access_token,
    jwks=jwks,
    audience="your-client-id",
    issuer="https://your-idp.example.com"
)
```

#### validate_multiple_token_signatures(tokens: List[Dict], jwks: Dict, audience: Optional[str] = None, issuer: Optional[str] = None) -> List[Dict]

Validate multiple JWT token signatures using provided JWKS.

**Parameters:**
- `tokens`: List of token dictionaries with 'token' and 'type' keys
- `jwks`: JWKS dictionary
- `audience`: Expected audience (aud) claim
- `issuer`: Expected issuer (iss) claim

**Returns:**
- List of validation results

**Note:** This is a standalone function that doesn't require a client instance. Use this when you have JWKS data and want to validate tokens independently.

**Example:**
```python
from a22a.core.validation import validate_multiple_token_signatures

tokens = [
    {'token': token1, 'type': 'access_token'},
    {'token': token2, 'type': 'id_token'}
]

results = validate_multiple_token_signatures(
    tokens=tokens,
    jwks=jwks,
    audience="your-client-id",
    issuer="https://your-idp.example.com"
)

for result in results:
    if result['valid']:
        print(f"Token valid: {result['payload'].get('sub')}")
    else:
        print(f"Token invalid: {result['error']}")
```

### Security Components

#### CryptographicAuthenticator Class

Cryptographic authentication for library access.

```python
from a22a.security.authenticator import CryptographicAuthenticator

auth = CryptographicAuthenticator()

# Generate authentication token
auth_token = auth.generate_hmac_token("client_id_123")

# Verify token
is_valid = auth.verify_hmac_token(auth_token, "client_id_123")

# Check rate limit
allowed = auth.check_rate_limit("client_id_123")

# Verify nonce
nonce = generate_secure_nonce()
is_valid = auth.verify_nonce(nonce)
```

#### InputSanitizer Class

Enhanced input validation and sanitization.

```python
from a22a.security.components.input_sanitizer import InputSanitizer

sanitizer = InputSanitizer()

# Sanitize JWT token
token = sanitizer.sanitize_jwt_token("eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiJ9...")

# Sanitize URL
url = sanitizer.sanitize_url("https://api.example.com/jwks")

# Sanitize client ID
client_id = sanitizer.sanitize_client_id("client_123")

# Sanitize JWK
sanitized_jwk = sanitizer.sanitize_jwk(jwk_data)
```

#### ResourceLimiter Class

Resource limiting and DoS protection.

```python
from a22a.security.components.resource_limiter import ResourceLimiter

limiter = ResourceLimiter()

# Limit response size
response = limiter.limit_response_size(response)

# Limit processing time
result = limiter.limit_processing_time(expensive_function, *args)

# Acquire request slot
limiter.acquire_request_slot(client_id)

# Release request slot
limiter.release_request_slot()

# Get resource usage stats
stats = limiter.get_resource_usage_stats()
```

#### SecurityAuditLogger Class

Advanced security audit logging.

```python
from a22a.security.components.audit_logger import SecurityAuditLogger

audit_logger = SecurityAuditLogger(log_file="security_audit.log")

# Log authentication attempts
audit_logger.log_authentication_attempt("client_123", True)

# Log token validation
audit_logger.log_token_validation("token_hash", True, validation_details)

# Log security violations
audit_logger.log_security_violation("injection_attempt", details)

# Log rate limit violations
audit_logger.log_rate_limit_violation("client_123", 100)

# Get audit summary
summary = audit_logger.get_audit_summary(time_window_minutes=60)
```

#### CodeInjectionProtector Class

Protection against code injection attacks.

```python
from a22a.security.components.injection_protector import CodeInjectionProtector

protector = CodeInjectionProtector()

# Validate JWK structure
if protector.validate_jwk_structure(jwk):
    sanitized_jwk = protector.sanitize_jwk_data(jwk)

# Validate algorithm name
if protector.validate_algorithm_name("RS256"):
    # Use algorithm safely
    pass

# Validate key type
if protector.validate_key_type("RSA"):
    # Use key type safely
    pass

# Get allowed algorithms
allowed_algorithms = protector.get_allowed_algorithms()

# Get allowed key types
allowed_key_types = protector.get_allowed_key_types()
```

#### SecureErrorHandler Class

Secure error handling to prevent information disclosure.

```python
from a22a.security.components.error_handler import SecureErrorHandler

error_handler = SecureErrorHandler(enable_debug=False)

# Handle errors securely
try:
    # Some operation
    pass
except Exception as e:
    error_message = error_handler.handle_error(e, "operation_context")
    # error_message contains sanitized message for users

# Get detailed error information
error_details = error_handler.get_error_details(e, "operation_context")

# Log security violations
error_handler.log_security_violation("injection_attempt", details, "WARNING")

# Sanitize exception for logging
sanitized_exception = error_handler.sanitize_exception_for_logging(e)
```

#### SecureHTTPClient Class

Secure HTTP client with TLS 1.3 preferred, TLS 1.2 fallback.

```python
from a22a.security.components.http_client import SecureHTTPClient, verify_tls_version

# Create secure HTTP client
http_client = SecureHTTPClient(timeout=30, verify_ssl=True)

# Make secure GET request
response = http_client.get("https://api.example.com/data")

# Verify TLS version
if verify_tls_version(response):
    print("✅ TLS 1.3 preferred, TLS 1.2 fallback working correctly")

# Make secure POST request
response = http_client.post("https://api.example.com/token", data=post_data)

# Close client
http_client.close()
```

### Security Utility Functions

#### generate_secure_nonce() -> str

Generate a secure nonce for anti-replay protection.

```python
from a22a.utils.crypto import generate_secure_nonce

nonce = generate_secure_nonce()
```

#### secure_wipe_memory(data: bytes) -> None

Securely wipe sensitive data from memory.

```python
from a22a.utils.crypto import secure_wipe_memory

sensitive_data = b"secret_token_data"
secure_wipe_memory(sensitive_data)
```

#### validate_cryptographic_parameters(jwk: Dict) -> bool

Validate cryptographic parameters in JWK.

```python
from a22a.utils.crypto import validate_cryptographic_parameters

if validate_cryptographic_parameters(jwk):
    # Use key safely
    pass
else:
    raise SecurityError("Insecure cryptographic parameters")
```

## 💡 Examples

### Google Cloud IAM Example

See `examples/google_cloud_iam_example.py` for a complete example using Google Cloud IAM.

#### Setup for Google Cloud IAM

1. **Create a Google Cloud Project**
2. **Enable APIs**: Enable the APIs you need
3. **Create a Service Account**:
   ```bash
   gcloud iam service-accounts create my-service-account \
     --display-name="My Service Account"
   ```
4. **Download Service Account Key**:
   ```bash
   gcloud iam service-accounts keys create key.json \
     --iam-account=my-service-account@your-project.iam.gserviceaccount.com
   ```
5. **Set Environment Variables** (see [Environment Variables](#environment-variables) section):
   ```bash
   export GOOGLE_CLOUD_CLIENT_ID="your-client-id"
   export GOOGLE_CLOUD_CLIENT_SECRET="your-client-secret"
   ```
#### Running the Google Cloud IAM Example

```bash
python examples/google_cloud_iam_example.py
```

### Security Example

See `examples/security_example.py` for a comprehensive demonstration of a22a's security features.

#### Running the Security Example

```bash
python examples/security_example.py
```

### Example Web Sequence

<img width="781" height="1076" alt="a22a_example_web_sequence" src="examples/websequence/a22a_example_web_sequence.png" />

## 🧪 Testing

### Run Tests

```bash
# Run all tests with unittest (recommended)
python -m unittest discover tests -v

# Run comprehensive test suite
python tests/run_tests.py

# Run specific test file
python -m unittest tests.test_a22a -v
python -m unittest tests.test_a22a_security -v

# Run with pytest (if installed)
python -m pytest tests/ -v

# Run with coverage (if pytest-cov is installed)
python -m pytest tests/ --cov=a22a

# Run specific test class
python -m unittest tests.test_a22a.TestOAuth2OIDCClient -v

# Run specific test method
python -m unittest tests.test_a22a.TestOAuth2OIDCClient.test_authenticate_success -v
```

### Test Documentation

For comprehensive test documentation, see [`tests/TEST_A22A.md`](tests/TEST_A22A.md).

### Test Coverage

The comprehensive test suite provides:

- ✅ **Function Coverage** - All functions and classes thoroughly tested
- ✅ **Complete Mocking** - All HTTP requests mocked to avoid network dependencies
- ✅ **Security Testing** - All security components tested
- ✅ **Error Scenarios** - Comprehensive error handling
- ✅ **Integration Testing** - End-to-end authentication flows
- ✅ **Performance Testing** - Timeout, caching, and resource limiting tests

### Test Categories

```bash
# Run core functionality tests only
python -m unittest tests.test_a22a -v

# Run security component tests only
python -m unittest tests.test_a22a_security -v

# Run configuration tests only
python -m unittest tests.test_config -v
```

> **Note:** The test suite uses comprehensive mocking to avoid real network requests during test runs. HTTP calls are mocked to ensure reliable, deterministic test execution.

## ⚠️ Error Handling

The library provides comprehensive error handling with the `OAuth2OIDCError` and `SecurityError` exceptions.

### Common Error Scenarios

1. **Authentication Failures**:
   ```python
   try:
       access_token = client.authenticate()
   except OAuth2OIDCError as e:
       print(f"Authentication failed: {e}")
   ```

2. **Token Validation Failures**:
   ```python
   try:
       payload = client.validate_token(token)
   except OAuth2OIDCError as e:
       print(f"Token validation failed: {e}")
   ```

3. **JWKS Retrieval Failures**:
   ```python
   try:
       jwks = client.get_jwks()
   except OAuth2OIDCError as e:
       print(f"JWKS retrieval failed: {e}")
   ```

4. **Security Violations**:
   ```python
   try:
       # Some operation
       pass
   except SecurityError as e:
       print(f"Security violation: {e}")
   ```

### Error Codes and Meanings

| Error Type | Error Code | Meaning | Resolution |
|------------|------------|---------|------------|
| `OAuth2OIDCError` | `authentication_failed` | IdP authentication failed | Check credentials and IdP status |
| `OAuth2OIDCError` | `token_validation_failed` | JWT token validation failed | Verify token format and signature |
| `OAuth2OIDCError` | `jwks_retrieval_failed` | JWKS retrieval failed | Check IdP JWKS endpoint |
| `SecurityError` | `insecure_tls_version` | TLS version below minimum | Upgrade to TLS 1.2+ |
| `SecurityError` | `rate_limit_exceeded` | Rate limit exceeded | Wait and retry |
| `SecurityError` | `invalid_input` | Input validation failed | Check input format |
| `SecurityError` | `resource_limit_exceeded` | Resource limit exceeded | Reduce request size/frequency |

### Network Error Handling

1. **Connection Timeouts**:
   ```python
   try:
       client.authenticate()
   except requests.exceptions.Timeout:
       print("Request timed out - check network connectivity")
   ```

2. **Connection Errors**:
   ```python
   try:
       client.authenticate()
   except requests.exceptions.ConnectionError:
       print("Connection failed - check IdP availability")
   ```

3. **TLS Verification Failures**:
   ```python
   try:
       client.authenticate()
   except SecurityError as e:
       if "TLS" in str(e):
           print("TLS verification failed - check certificate configuration")
   ```

### Rate Limiting Error Responses

When rate limits are exceeded, the library returns specific error responses:

```python
try:
    client.authenticate()
except SecurityError as e:
    if "rate limit" in str(e).lower():
        print("Rate limit exceeded - wait before retrying")
        # Check rate limit status
        stats = client.security.get_resource_usage_stats()
        print(f"Current rate: {stats['total_requests_in_window']} requests")
```

## 🔐 Security Considerations

1. **Token Storage**: Store tokens securely and never log them
2. **Client Secrets**: Keep client secrets secure and rotate regularly
3. **Audience Validation**: Always validate the audience claim
4. **Issuer Validation**: Always validate the issuer claim
5. **Token Expiration**: Handle token expiration gracefully
6. **HTTPS**: Always use HTTPS for all communications

## ⚡ Performance Considerations

1. **Caching**: The library automatically caches tokens and JWKS
2. **Connection Pooling**: Uses requests session for connection reuse
3. **Configurable Timeouta**: Configure appropriate timeouts (see associated variables)

### Caching

- **Token Cache Hit Rate**: (depends on configuration and use case)
- **JWKS Cache Hit Rate**: (refreshed only when expired)
- **Cache Eviction**: Automatic TTL-based cleanup
- **Memory Efficiency**: LRU-style eviction for optimal memory usage

### Concurrency

- **Default Limit**: 10 concurrent requests
- **Configurable**: Up to 100+ concurrent requests
- **Rate Limiting**: 3000 requests/minute default
- **Resource Protection**: Automatic DoS protection

## 📝 Logging and Monitoring

The library provides comprehensive logging. Configure logging level as needed:

```python
import logging
logging.basicConfig(level=logging.INFO)
```

Statistics can be collected using simple Python statements:

```python
stats = client.security.get_resource_usage_stats()
print(f"Active requests: {stats['active_requests']}")
print(f"Cache hit rate: {stats.get('cache_hit_rate', 'N/A')}")
print(f"Average response time: {stats.get('avg_response_time', 'N/A')}ms")
```

## 🤝 Contributing

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Add tests
5. Submit a pull request

## 🛠️ Development

### Setup Development Environment

```bash
# Clone the repository
git clone https://github.com/aethercloud-ai/a22a.git
cd a22a

# Install in development mode
pip install -e ".[dev]"

# Install pre-commit hooks
pre-commit install
```

### Running Tests

```bash
# Run all tests
pytest

# Run with coverage
pytest --cov=a22a --cov-report=html

# Run linting
flake8 src/a22a/
black src/a22a/
mypy src/a22a/
```

## 📄 License

This library is licensed under the Apache 2.0 License.

## 💬 Support

For issues and questions:
1. Check the documentation
2. Review the examples
3. Open an issue on GitHub

## 📋 Changelog

### Version 0.0.1
- Initial release
- OAuth2/OIDC client credentials flow
- JWT token validation
- JWKS support
- Google Cloud IAM example
- Comprehensive error handling 
