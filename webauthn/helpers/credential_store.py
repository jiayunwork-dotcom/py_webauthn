"""An optional, in-process store of registered WebAuthn credentials.

`CredentialStore` keeps credential state in process memory and behind a lock so that the
registration verifier, the authentication options generator, and the authentication verifier
all observe the same state. A credential is keyed by the pair ``(rp_id, credential_id)`` and
records the user it belongs to, its public key, its signature counter, and whether it has been
revoked.

The store is designed for two-phase ceremonies:

* `CredentialStore.begin_registration()` reserves the credential key before attestation
  verification runs; `CredentialStore.commit_registration()` stores the credential only after
  verification succeeds, and `CredentialStore.abort_registration()` releases the reservation on
  failure.
* `CredentialStore.begin_authentication()` snapshots an active credential and marks it as
  in-flight before signature verification runs; `CredentialStore.commit_authentication()`
  re-validates the credential (so a revocation that landed mid-verification still fails the
  ceremony), advances the signature counter, and clears the in-flight marker, while
  `CredentialStore.abort_authentication()` releases the marker on failure.

Only the credential being verified is ever marked in-flight. Revoking or verifying another
credential never waits on it.
"""

import threading
from dataclasses import dataclass
from typing import Dict, Iterable, List, Optional, Tuple

from .exceptions import (
    CredentialAlreadyRegistered,
    CredentialInUse,
    CredentialNotFound,
    CredentialRevoked,
    NoUsableCredentials,
    SignCountReplay,
)


@dataclass(frozen=True)
class StoredCredential:
    """A credential record held by a `CredentialStore`.

    Attributes:
        `rp_id`: The Relying Party ID the credential was registered for.
        `credential_id`: The credential's ID. Together with `rp_id` this is the store's key.
        `user_id`: The user handle the credential was registered to.
        `credential_public_key`: The credential's COSE-encoded public key.
        `sign_count`: The signature counter last recorded for the credential.
        `revoked`: Whether the credential has been revoked.
    """

    rp_id: str
    credential_id: bytes
    user_id: bytes
    credential_public_key: bytes
    sign_count: int
    revoked: bool = False


@dataclass
class _CredentialStoreEntry:
    user_id: bytes
    credential_public_key: bytes
    sign_count: int
    revoked: bool = False
    # A token object while an authentication is in-flight for this credential, otherwise None.
    # A separate registration marker is not needed: a credential key cannot be registered a
    # second time while an entry exists, and the registration reservation below covers keys that
    # do not have an entry yet.
    verifier_token: Optional[object] = None


@dataclass(frozen=True)
class CredentialAuthentication:
    """A snapshot of a credential taken when an authentication begins.

    Attributes:
        `credential`: The credential record as it was when the authentication started.
        `current_sign_count`: The signature counter in the store at that moment; the value
          signature counter checks must be measured against.
        `token`: Opaque token used by `commit_authentication()` and `abort_authentication()`.
    """

    credential: StoredCredential
    current_sign_count: int
    token: object


@dataclass(frozen=True)
class CredentialRegistration:
    """A reservation of a credential key for an in-progress registration.

    Attributes:
        `rp_id`: The Relying Party ID the credential is being registered for.
        `credential_id`: The credential ID being registered.
        `user_id`: The user handle the credential is being registered to.
        `token`: Opaque token used by `commit_registration()` and `abort_registration()`.
    """

    rp_id: str
    credential_id: bytes
    user_id: bytes
    token: object


def _as_bytes(value: object, name: str) -> bytes:
    if not isinstance(value, bytes):
        raise ValueError(f"{name} must be bytes")
    return bytes(value)


def _credential_id_bytes(value: object) -> bytes:
    """Accept raw credential ID bytes or a descriptor with an `id` attribute."""
    if isinstance(value, bytes):
        return bytes(value)

    descriptor_id = getattr(value, "id", None)
    if isinstance(descriptor_id, bytes):
        return bytes(descriptor_id)

    raise ValueError("credential IDs must be bytes or credential descriptors")


class CredentialStore:
    """A thread-safe, in-process store of registered credentials.

    Every method is safe to call from multiple threads. Cryptographic verification never runs
    while the store's lock is held: the ``begin_*`` methods snapshot the state needed for
    verification and the ``commit_*`` methods re-validate it before writing anything.

    The store keeps state for the lifetime of the process; it does not expire entries or
    persist them to disk.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._entries: Dict[Tuple[str, bytes], _CredentialStoreEntry] = {}
        # Credential keys reserved by registrations that have not committed or aborted yet
        self._pending_registrations: Dict[Tuple[str, bytes], object] = {}

    ########
    # Introspection
    ########

    def __len__(self) -> int:
        """Return the number of stored credentials, including revoked ones."""
        with self._lock:
            return len(self._entries)

    def __contains__(self, item: Tuple[str, bytes]) -> bool:
        """Return whether an (rp_id, credential_id) pair has ever been registered."""
        rp_id, credential_id = item
        key = (rp_id, _credential_id_bytes(credential_id))
        with self._lock:
            return key in self._entries

    def get(self, rp_id: str, credential_id: bytes) -> StoredCredential:
        """Return the stored record for an (rp_id, credential ID) pair.

        Raises:
            `CredentialNotFound` if the pair was never registered. Revoked credentials are
            returned with `StoredCredential.revoked` set to `True`.
        """
        key = (rp_id, _as_bytes(credential_id, "credential_id"))
        with self._lock:
            entry = self._entries.get(key)
            if entry is None:
                raise CredentialNotFound(
                    f"No credential is registered for rp_id={rp_id!r}, credential_id={key[1]!r}"
                )
            return self._snapshot(key, entry)

    def is_active(self, rp_id: str, credential_id: bytes) -> bool:
        """Return whether the pair identifies a registered, non-revoked credential."""
        try:
            return not self.get(rp_id, credential_id).revoked
        except CredentialNotFound:
            return False

    def is_revoked(self, rp_id: str, credential_id: bytes) -> bool:
        """Return whether the pair identifies a revoked credential."""
        try:
            return self.get(rp_id, credential_id).revoked
        except CredentialNotFound:
            return False

    def list_credentials(
        self,
        rp_id: str,
        user_id: Optional[bytes] = None,
        *,
        include_revoked: bool = False,
    ) -> List[StoredCredential]:
        """Return stored credentials, optionally restricted to one user.

        Revoked credentials are omitted unless `include_revoked` is true.
        """
        user_id_bytes = None if user_id is None else _as_bytes(user_id, "user_id")
        results: List[StoredCredential] = []
        with self._lock:
            for key, entry in self._entries.items():
                if key[0] != rp_id:
                    continue
                if user_id_bytes is not None and entry.user_id != user_id_bytes:
                    continue
                if entry.revoked and not include_revoked:
                    continue
                results.append(self._snapshot(key, entry))
        return results

    def active_credential_ids(
        self,
        rp_id: str,
        user_id: bytes,
        allow_credentials: Optional[Iterable[object]] = None,
    ) -> List[bytes]:
        """Return the active credential IDs to list in authentication options.

        Only credentials registered for `rp_id` and `user_id` that have not been revoked are
        considered. When `allow_credentials` is provided, the result is further restricted to
        the IDs in that list (raw bytes or descriptors with an `id`).

        Raises:
            `NoUsableCredentials` if filtering leaves no credential.
        """
        user_id_bytes = _as_bytes(user_id, "user_id")

        allowed_ids: Optional[set] = None
        if allow_credentials is not None:
            allowed_ids = {_credential_id_bytes(item) for item in allow_credentials}

        with self._lock:
            matches = [
                key[1]
                for key, entry in self._entries.items()
                if key[0] == rp_id
                and entry.user_id == user_id_bytes
                and not entry.revoked
                and (allowed_ids is None or key[1] in allowed_ids)
            ]

        if not matches:
            raise NoUsableCredentials(
                "No active credential is available for this user and RP"
                + (
                    " after applying allow_credentials"
                    if allowed_ids is not None
                    else ""
                )
            )

        return matches

    def clear(self) -> None:
        """Remove every credential and pending registration from the store."""
        with self._lock:
            self._entries.clear()
            self._pending_registrations.clear()

    ########
    # Registration (two-phase)
    ########

    def begin_registration(
        self,
        *,
        rp_id: str,
        credential_id: bytes,
        user_id: bytes,
    ) -> CredentialRegistration:
        """Reserve an (rp_id, credential ID) pair before attestation is verified.

        The pair can only ever be registered once: this raises if a credential already exists
        for it, including a revoked one, or if another registration has already reserved it.

        Raises:
            `CredentialAlreadyRegistered` if the pair is taken.
        """
        credential_id_bytes = _as_bytes(credential_id, "credential_id")
        user_id_bytes = _as_bytes(user_id, "user_id")
        key = (rp_id, credential_id_bytes)
        token = object()

        with self._lock:
            if key in self._entries:
                raise CredentialAlreadyRegistered(
                    "A credential is already registered for this rp_id and credential ID, "
                    "including revoked credentials"
                )
            if key in self._pending_registrations:
                raise CredentialAlreadyRegistered(
                    "This credential ID is already being registered concurrently"
                )
            self._pending_registrations[key] = token

        return CredentialRegistration(
            rp_id=rp_id,
            credential_id=credential_id_bytes,
            user_id=user_id_bytes,
            token=token,
        )

    def commit_registration(
        self,
        registration: CredentialRegistration,
        *,
        credential_public_key: bytes,
        sign_count: int,
    ) -> StoredCredential:
        """Store a verified credential for a reservation returned by `begin_registration()`.

        The initial signature counter comes straight from the verified attestation. Only a
        successful attestation verification should reach this call.

        Raises:
            `CredentialAlreadyRegistered` if another committed registration won the race.
        """
        public_key_bytes = _as_bytes(credential_public_key, "credential_public_key")
        if (
            not isinstance(sign_count, int)
            or isinstance(sign_count, bool)
            or sign_count < 0
        ):
            raise ValueError("sign_count must be a non-negative integer")

        key = (registration.rp_id, registration.credential_id)
        with self._lock:
            pending_token = self._pending_registrations.get(key)
            if pending_token is not registration.token:
                raise CredentialAlreadyRegistered(
                    "Registration reservation is no longer valid for this credential"
                )
            if key in self._entries:
                # Defensive: begin_registration() should already have prevented this
                del self._pending_registrations[key]
                raise CredentialAlreadyRegistered(
                    "A credential is already registered for this rp_id and credential ID"
                )

            entry = _CredentialStoreEntry(
                user_id=registration.user_id,
                credential_public_key=public_key_bytes,
                sign_count=sign_count,
            )
            self._entries[key] = entry
            del self._pending_registrations[key]
            return self._snapshot(key, entry)

    def abort_registration(self, registration: CredentialRegistration) -> None:
        """Release a registration reservation after a failed verification."""
        key = (registration.rp_id, registration.credential_id)
        with self._lock:
            if self._pending_registrations.get(key) is registration.token:
                del self._pending_registrations[key]

    def register(
        self,
        *,
        rp_id: str,
        credential_id: bytes,
        user_id: bytes,
        credential_public_key: bytes,
        sign_count: int,
    ) -> StoredCredential:
        """Reserve and immediately commit a credential in one step.

        Useful for callers that have already verified an attestation themselves. Raises the
        same exceptions as `begin_registration()`.
        """
        registration = self.begin_registration(
            rp_id=rp_id,
            credential_id=credential_id,
            user_id=user_id,
        )
        try:
            return self.commit_registration(
                registration,
                credential_public_key=credential_public_key,
                sign_count=sign_count,
            )
        except BaseException:
            self.abort_registration(registration)
            raise

    ########
    # Authentication (two-phase)
    ########

    def begin_authentication(
        self,
        *,
        rp_id: str,
        credential_id: bytes,
        user_id: bytes,
    ) -> CredentialAuthentication:
        """Snapshot an active credential for an in-flight authentication.

        Raises:
            `CredentialNotFound` if the pair was never registered for this user.
            `CredentialRevoked` if the credential has been revoked.
            `CredentialInUse` if the credential is already being verified by another caller.
        """
        credential_id_bytes = _as_bytes(credential_id, "credential_id")
        user_id_bytes = _as_bytes(user_id, "user_id")
        key = (rp_id, credential_id_bytes)
        token = object()

        with self._lock:
            entry = self._entries.get(key)
            if entry is None or entry.user_id != user_id_bytes:
                raise CredentialNotFound(
                    "No active credential matches this rp_id, credential ID, and user ID"
                )
            if entry.revoked:
                raise CredentialRevoked("Credential has been revoked")
            if entry.verifier_token is not None:
                raise CredentialInUse(
                    "Credential is already being verified concurrently"
                )

            entry.verifier_token = token
            snapshot = self._snapshot(key, entry)
            return CredentialAuthentication(
                credential=snapshot,
                current_sign_count=entry.sign_count,
                token=token,
            )

    def commit_authentication(
        self,
        authentication: CredentialAuthentication,
        *,
        new_sign_count: int,
    ) -> StoredCredential:
        """Validate against current store state and record a successful authentication.

        The check is performed against whatever is in the store when this call runs, not the
        snapshot taken by `begin_authentication()`: a revocation that landed while signature
        verification was running still fails the ceremony. A zero response count against a zero
        stored count is accepted; otherwise the response count must be strictly greater than the
        stored count. On success the new count is written and the in-flight marker is cleared.

        Raises:
            `CredentialRevoked`, `CredentialInUse`, or `SignCountReplay` if the authentication
            can no longer be committed.
        """
        if (
            not isinstance(new_sign_count, int)
            or isinstance(new_sign_count, bool)
            or new_sign_count < 0
        ):
            raise ValueError("new_sign_count must be a non-negative integer")

        key = (
            authentication.credential.rp_id,
            authentication.credential.credential_id,
        )
        with self._lock:
            entry = self._entries.get(key)
            if entry is None or entry.verifier_token is not authentication.token:
                # The reservation was lost (e.g. the store was cleared) or handed off somehow
                raise CredentialInUse(
                    "Authentication reservation is no longer valid for this credential"
                )
            if entry.revoked:
                entry.verifier_token = None
                raise CredentialRevoked(
                    "Credential was revoked before authentication completed"
                )

            stored_count = entry.sign_count
            if not (
                (new_sign_count == 0 and stored_count == 0)
                or new_sign_count > stored_count
            ):
                entry.verifier_token = None
                raise SignCountReplay(
                    f"Response sign count of {new_sign_count} was not greater than the "
                    f"stored count of {stored_count}"
                )

            entry.sign_count = new_sign_count
            entry.verifier_token = None
            return self._snapshot(key, entry)

    def abort_authentication(self, authentication: CredentialAuthentication) -> None:
        """Release an authentication reservation after a failed verification.

        The stored signature counter is left untouched.
        """
        key = (
            authentication.credential.rp_id,
            authentication.credential.credential_id,
        )
        with self._lock:
            entry = self._entries.get(key)
            if entry is not None and entry.verifier_token is authentication.token:
                entry.verifier_token = None

    ########
    # Revocation
    ########

    def revoke(self, rp_id: str, credential_id: bytes) -> None:
        """Revoke the credential stored for an (rp_id, credential ID) pair.

        Revocation takes effect immediately: in-flight authentications for this credential fail
        when they attempt to commit, and no new authentication may begin. Other credentials are
        unaffected.

        Raises:
            `CredentialNotFound` if the pair was never registered.
        """
        key = (rp_id, _as_bytes(credential_id, "credential_id"))
        with self._lock:
            entry = self._entries.get(key)
            if entry is None:
                raise CredentialNotFound(
                    f"No credential is registered for rp_id={rp_id!r}, credential_id={key[1]!r}"
                )
            entry.revoked = True

    def restore(self, rp_id: str, credential_id: bytes) -> None:
        """Undo a revocation, making the credential active again.

        The signature counter is unchanged. Raises `CredentialNotFound` for an unknown pair.
        """
        key = (rp_id, _as_bytes(credential_id, "credential_id"))
        with self._lock:
            entry = self._entries.get(key)
            if entry is None:
                raise CredentialNotFound(
                    f"No credential is registered for rp_id={rp_id!r}, credential_id={key[1]!r}"
                )
            entry.revoked = False

    ########
    # Internals
    ########

    @staticmethod
    def _snapshot(
        key: Tuple[str, bytes],
        entry: _CredentialStoreEntry,
    ) -> StoredCredential:
        return StoredCredential(
            rp_id=key[0],
            credential_id=key[1],
            user_id=entry.user_id,
            credential_public_key=entry.credential_public_key,
            sign_count=entry.sign_count,
            revoked=entry.revoked,
        )
