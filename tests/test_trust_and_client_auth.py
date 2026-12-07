#!/usr/bin/env python3
"""
Tests for trusted issuers and token endpoint client authentication in a22a.

Trusted issuers: OAuth2OIDCClient.validate_token accepts tokens from the
client's own IdP and configured trusted issuers, and rejects any other issuer.
Client authentication: OAuth2OIDCClient.authenticate sends each configured
token_endpoint_auth_method in its standard form.
"""

import base64
import json
import time
import unittest
from unittest.mock import patch

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from a22a.config import ClientConfig, TrustedIssuer
from a22a.config.client_config import TOKEN_ENDPOINT_AUTH_METHODS
from a22a.core.client import OAuth2OIDCClient
from a22a.utils.exceptions import SecurityError

HOME_ISSUER = "https://home-idp.example.com"
PARTNER_ISSUER = "https://partner-idp.example.com"
CLIENT_ID = "agent-a"


def _b64url_uint(value: int) -> str:
    """Encode an integer as unpadded base64url, the JWK form of RSA parameters."""
    raw = value.to_bytes((value.bit_length() + 7) // 8, 'big')
    return base64.urlsafe_b64encode(raw).rstrip(b'=').decode('ascii')


def _rsa_key_and_jwks(kid: str):
    """Return a fresh RSA private key and a JWKS publishing its public key under kid."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    numbers = key.public_key().public_numbers()
    jwk = {"kty": "RSA", "kid": kid, "use": "sig", "alg": "RS256",
           "n": _b64url_uint(numbers.n), "e": _b64url_uint(numbers.e)}
    return key, {"keys": [jwk]}


class _Response:
    """Minimal HTTP response carrying a JSON body, as the secure HTTP client returns it."""

    def __init__(self, body, status_code=200):
        self.status_code = status_code
        self.content = json.dumps(body).encode('utf-8')
        self.headers = {'content-length': str(len(self.content))}
        self.text = self.content.decode('utf-8')
        self._body = body

    def json(self):
        return self._body


class _FakeHTTPClient:
    """Stands in for SecureHTTPClient: serves fixed documents by URL and records POSTs."""

    def __init__(self, documents, token_response=None):
        self.documents = documents
        self.token_response = token_response
        self.posts = []

    def get(self, url, **kwargs):
        return _Response(self.documents[url])

    def post(self, url, data=None, **kwargs):
        self.posts.append({'url': url, 'data': data, 'kwargs': kwargs})
        return _Response(self.token_response)


def _make_client(fake_http, **config_kwargs):
    """Create an OAuth2OIDCClient for the home IdP over a fake HTTP client."""
    config = ClientConfig(idp_name="Home IdP", idp_endpoint=HOME_ISSUER,
                          client_id=CLIENT_ID, client_secret="s3cret value", **config_kwargs)
    with patch('a22a.core.client.SecureHTTPClient', return_value=fake_http), \
            patch('a22a.core.client.verify_tls_version', return_value=True):
        return OAuth2OIDCClient(config)


def _home_documents(home_jwks):
    """Discovery document and JWKS of the home IdP, keyed by URL."""
    return {
        f"{HOME_ISSUER}/.well-known/openid-configuration": {
            "issuer": HOME_ISSUER,
            "token_endpoint": f"{HOME_ISSUER}/oauth2/token",
            "jwks_uri": f"{HOME_ISSUER}/jwks.json",
        },
        f"{HOME_ISSUER}/jwks.json": home_jwks,
    }


def _token(key, kid, issuer):
    """Sign an access token for CLIENT_ID from the given issuer."""
    now = int(time.time())
    claims = {"iss": issuer, "sub": "agent-b", "aud": CLIENT_ID, "iat": now, "exp": now + 600}
    return jwt.encode(claims, key, algorithm="RS256", headers={"kid": kid})


class TestTrustedIssuers(unittest.TestCase):
    """Tokens are accepted only from the client's IdP and configured trusted issuers."""

    def setUp(self):
        self.home_key, self.home_jwks = _rsa_key_and_jwks("home-1")
        self.partner_key, self.partner_jwks = _rsa_key_and_jwks("partner-1")

    def test_token_from_trusted_partner_issuer_is_accepted(self):
        """A partner IdP's token validates against the partner's own discovered JWKS."""
        documents = _home_documents(self.home_jwks)
        documents[f"{PARTNER_ISSUER}/.well-known/openid-configuration"] = {
            "issuer": PARTNER_ISSUER, "jwks_uri": f"{PARTNER_ISSUER}/keys"}
        documents[f"{PARTNER_ISSUER}/keys"] = self.partner_jwks
        client = _make_client(_FakeHTTPClient(documents),
                              trusted_issuers=[TrustedIssuer(PARTNER_ISSUER)])

        payload = client.validate_token(_token(self.partner_key, "partner-1", PARTNER_ISSUER),
                                        audience=CLIENT_ID)

        self.assertEqual(payload["iss"], PARTNER_ISSUER)

    def test_token_from_untrusted_issuer_is_rejected(self):
        """A validly signed token from an issuer that is not configured is rejected."""
        rogue_issuer = "https://rogue-idp.example.com"
        client = _make_client(_FakeHTTPClient(_home_documents(self.home_jwks)))

        with self.assertRaises(SecurityError):
            client.validate_token(_token(self.home_key, "home-1", rogue_issuer))


class TestTokenEndpointClientAuthentication(unittest.TestCase):
    """Each token endpoint auth method is sent in its standard form."""

    def setUp(self):
        self.home_key, self.home_jwks = _rsa_key_and_jwks("home-1")
        self.client_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.client_key_pem = self.client_key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption()).decode('ascii')
        self.access_token = _token(self.home_key, "home-1", HOME_ISSUER)

    def _config_for(self, method):
        """Config fields that select one auth method with its key material."""
        if method == 'private_key_jwt':
            return {'token_endpoint_auth_method': method, 'private_key': self.client_key_pem,
                    'private_key_id': 'client-key-1'}
        if method in ('tls_client_auth', 'self_signed_tls_client_auth'):
            return {'token_endpoint_auth_method': method,
                    'tls_client_cert': '/certs/agent.pem', 'tls_client_key': '/certs/agent.key'}
        return {'token_endpoint_auth_method': method}

    def test_each_auth_method_request_form(self):
        """The token request carries exactly the credentials its auth method defines."""
        token_endpoint = f"{HOME_ISSUER}/oauth2/token"
        for method in TOKEN_ENDPOINT_AUTH_METHODS:
            with self.subTest(method=method):
                fake_http = _FakeHTTPClient(_home_documents(self.home_jwks),
                                            {"access_token": self.access_token, "expires_in": 3600})
                client = _make_client(fake_http, **self._config_for(method))
                client.authenticate()
                sent = fake_http.posts[-1]
                data, kwargs = sent['data'], sent['kwargs']

                self.assertEqual(data['grant_type'], 'client_credentials')
                self.assertNotIn('auth_token', data)
                if method == 'client_secret_post':
                    self.assertEqual(data['client_secret'], 's3cret value')
                elif method == 'client_secret_basic':
                    # RFC 6749 section 2.3.1: form-encoded id and secret in a Basic header.
                    expected = base64.b64encode(b"agent-a:s3cret+value").decode('ascii')
                    self.assertEqual(kwargs['headers']['Authorization'], f"Basic {expected}")
                    self.assertNotIn('client_secret', data)
                    self.assertNotIn('client_id', data)
                elif method == 'private_key_jwt':
                    self.assertEqual(data['client_assertion_type'],
                                     'urn:ietf:params:oauth:client-assertion-type:jwt-bearer')
                    claims = jwt.decode(data['client_assertion'], self.client_key.public_key(),
                                        algorithms=['RS256'], audience=token_endpoint)
                    self.assertEqual((claims['iss'], claims['sub']), (CLIENT_ID, CLIENT_ID))
                    self.assertIn('jti', claims)
                    self.assertEqual(jwt.get_unverified_header(data['client_assertion'])['kid'],
                                     'client-key-1')
                    self.assertNotIn('client_secret', data)
                else:
                    self.assertEqual(kwargs['cert'], ('/certs/agent.pem', '/certs/agent.key'))
                    self.assertEqual(data['client_id'], CLIENT_ID)
                    self.assertNotIn('client_secret', data)

    def test_private_key_jwt_without_key_material_is_rejected(self):
        """A private_key_jwt client with neither a key nor an assertion provider fails at construction."""
        with self.assertRaises(ValueError):
            _make_client(_FakeHTTPClient(_home_documents(self.home_jwks)),
                         token_endpoint_auth_method='private_key_jwt')


if __name__ == '__main__':
    unittest.main()
