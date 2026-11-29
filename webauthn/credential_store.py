"""Convenience re-export of the in-process credential store.

The implementation lives in `webauthn.helpers.credential_store`; this module lets callers import
it from the package root as `webauthn.credential_store` too.
"""

from .helpers.credential_store import (
    CredentialAuthentication,
    CredentialRegistration,
    CredentialStore,
    StoredCredential,
)

__all__ = [
    "CredentialAuthentication",
    "CredentialRegistration",
    "CredentialStore",
    "StoredCredential",
]
