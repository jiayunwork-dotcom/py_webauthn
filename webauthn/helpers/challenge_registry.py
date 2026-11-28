import threading
import time
from dataclasses import dataclass
from enum import Enum
from typing import Callable, Dict, FrozenSet, Iterable, Optional, Tuple, Union

from .exceptions import (
    ChallengeRegistryFull,
    InvalidAuthenticationResponse,
    InvalidRegistrationResponse,
)


class ChallengeFlow(str, Enum):
    """The WebAuthn ceremony a registered challenge may be used to verify.

    Challenges are registered for exactly one flow. A registration challenge cannot be used to
    verify an authentication response, and an authentication challenge cannot be used to verify a
    registration response.
    """

    REGISTRATION = "registration"
    AUTHENTICATION = "authentication"


# Alias for callers that prefer to speak of a challenge's "type" instead of its "flow"
ChallengeType = ChallengeFlow


@dataclass
class _ChallengeRegistryEntry:
    challenge: bytes
    rp_id: str
    flow: ChallengeFlow
    expires_at: Optional[float]
    user_id: Optional[bytes] = None
    allowed_credential_ids: Optional[FrozenSet[bytes]] = None
    claimed_by: Optional[object] = None


class ChallengeRegistryClaim:
    """An in-progress claim of a registered challenge.

    A claim prevents two concurrent verifications from both succeeding with the same challenge.
    Call `consume()` after verification succeeds, or `release()` if verification fails so that a
    later verification may use the challenge again.
    """

    def __init__(
        self,
        registry: "ChallengeRegistry",
        key: Tuple[str, ChallengeFlow, bytes],
        token: object,
    ) -> None:
        self._registry = registry
        self._key = key
        self._token = token
        self._finished = False

    def consume(self) -> None:
        """Remove the challenge from the registry after a successful verification."""
        if self._finished:
            return

        self._registry._consume(self._key, self._token)
        self._finished = True

    # Alias commonly used by callers that think in terms of committing a verification
    commit = consume

    def release(self) -> None:
        """Release the claim after a failed verification without consuming the challenge."""
        if self._finished:
            return

        self._registry._release(self._key, self._token)
        self._finished = True

    # Alias commonly used by callers that think in terms of aborting a verification
    abort = release


class ChallengeRegistry:
    """An optional, thread-safe registry of issued WebAuthn challenges.

    `generate_registration_options()` and `generate_authentication_options()` can register the
    challenge they issue in a `ChallengeRegistry`. The matching `verify_*_response()` method can
    then claim and consume that challenge. This makes challenges single-use, gives them a bounded
    lifetime, and bounds how many may be outstanding without requiring the caller to maintain their
    own bookkeeping.

    Challenges are isolated by RP ID and ceremony type. Registration challenges are additionally
    bound to the `user.id` present in the registration options, and authentication challenges may
    be bound to a set of allowed credential IDs (`allow_credentials`).

    Args:
        `ttl`: How long, in seconds, an entry remains usable after it is registered. Entries older
          than this are treated as expired and removed whenever the registry is used.
        `capacity`: The maximum number of unexpired entries the registry will hold. When a new
          challenge would exceed this limit, expired entries are removed first; if there is still
          no room then issuance is rejected with `ChallengeRegistryFull`. Unexpired entries are
          never evicted to make room.
        (optional) `clock`: A monotonic clock function used to determine expiry. Defaults to
          `time.monotonic`. Overriding this is useful in tests.
    """

    def __init__(
        self,
        ttl: Optional[float] = 300.0,
        capacity: Optional[int] = 1024,
        *,
        clock: Optional[Callable[[], float]] = None,
        ttl_seconds: Optional[float] = None,
        max_entries: Optional[int] = None,
        max_size: Optional[int] = None,
        max_challenges: Optional[int] = None,
        max_capacity: Optional[int] = None,
    ) -> None:
        if ttl_seconds is not None:
            ttl = ttl_seconds
        for alias in (max_entries, max_size, max_challenges, max_capacity):
            if alias is not None:
                capacity = alias

        # `ttl=None` disables expiry; `capacity=None` disables the size limit
        if capacity is not None and capacity < 0:
            raise ValueError("capacity cannot be negative")
        if ttl is not None and ttl < 0:
            raise ValueError("ttl cannot be negative")

        self._ttl = ttl
        self._capacity = capacity
        self._clock = clock if clock is not None else time.monotonic
        self._lock = threading.Lock()
        self._entries: Dict[Tuple[str, ChallengeFlow, bytes], _ChallengeRegistryEntry] = {}

    @property
    def ttl(self) -> Optional[float]:
        return self._ttl

    @property
    def capacity(self) -> Optional[int]:
        return self._capacity

    @property
    def size(self) -> int:
        """Return the number of unexpired entries currently in the registry."""
        return len(self)

    def __len__(self) -> int:
        """Return the number of unexpired entries currently in the registry."""
        with self._lock:
            self._purge_expired(self._clock())
            return len(self._entries)

    def clear(self) -> None:
        """Remove all entries from the registry."""
        with self._lock:
            self._entries.clear()

    def register(
        self,
        challenge: bytes,
        rp_id: str,
        flow: Optional[Union[ChallengeFlow, str]] = None,
        user_id: Optional[bytes] = None,
        allow_credentials: Optional[Iterable[object]] = None,
        *,
        challenge_type: Optional[Union[ChallengeFlow, str]] = None,
        ceremony: Optional[Union[ChallengeFlow, str]] = None,
    ) -> None:
        """Register a challenge that may later be used to verify one response.

        Args:
            `challenge`: The challenge included in the issued options.
            `rp_id`: The RP ID the options were generated for.
            `flow`: Which ceremony the challenge is for, either `"registration"` or
              `"authentication"`.
            (optional) `user_id`: The `user.id` from the registration options. Required when
              registering a registration challenge; verification must supply the same value.
            (optional) `allow_credentials`: Credential IDs (or descriptors) allowed to satisfy an
              authentication challenge. When non-empty, verification must use one of these
              credentials. An empty or missing value places no restriction on the credential.

        Raises:
            `webauthn.helpers.exceptions.ChallengeRegistryFull` if there is no room for a new
            unexpired entry.
        """
        flow_value = _resolve_flow(flow, challenge_type, ceremony)
        challenge_bytes = _normalize_bytes(challenge, "challenge")

        if flow_value == ChallengeFlow.REGISTRATION:
            if user_id is None:
                raise ValueError("user_id is required for a registration challenge")
            user_id_bytes: Optional[bytes] = _normalize_bytes(user_id, "user_id")
        else:
            user_id_bytes = None

        allowed_ids: Optional[FrozenSet[bytes]] = None
        if flow_value == ChallengeFlow.AUTHENTICATION and allow_credentials:
            allowed_ids = frozenset(
                _normalize_credential_id(credential_id) for credential_id in allow_credentials
            )

        key = (rp_id, flow_value, challenge_bytes)

        with self._lock:
            now = self._clock()
            self._purge_expired(now)

            if (
                key not in self._entries
                and self._capacity is not None
                and len(self._entries) >= self._capacity
            ):
                raise ChallengeRegistryFull(
                    f"Challenge registry is full (capacity: {self._capacity})"
                )

            existing = self._entries.get(key)

            # Re-registering a challenge must never strand an in-flight verification from an
            # earlier issuance: it would otherwise be able to consume the fresh entry without
            # having been issued after this call
            if existing is not None and existing.claimed_by is not None:
                raise ChallengeRegistryFull(
                    "Challenge is already being verified concurrently; cannot re-register it"
                )

            self._entries[key] = _ChallengeRegistryEntry(
                challenge=challenge_bytes,
                rp_id=rp_id,
                flow=flow_value,
                expires_at=(None if self._ttl is None else now + self._ttl),
                user_id=user_id_bytes,
                allowed_credential_ids=allowed_ids,
            )

    def claim(
        self,
        challenge: bytes,
        rp_id: str,
        flow: Optional[Union[ChallengeFlow, str]] = None,
        user_id: Optional[bytes] = None,
        credential_id: Optional[bytes] = None,
        *,
        challenge_type: Optional[Union[ChallengeFlow, str]] = None,
        ceremony: Optional[Union[ChallengeFlow, str]] = None,
    ) -> ChallengeRegistryClaim:
        """Atomically claim a registered challenge for a verification attempt.

        Only one caller may hold a claim for a challenge at a time. Other concurrent callers are
        rejected immediately with the flow's normal verification exception. A claim must be
        finished with either `ChallengeRegistryClaim.consume()` (success) or
        `ChallengeRegistryClaim.release()` (failure).

        Raises:
            `InvalidRegistrationResponse` or `InvalidAuthenticationResponse` if the challenge is
            missing, expired, belongs to another RP or ceremony, is already being verified, is
            bound to another user, or does not permit the presented credential.
        """
        flow_value = _resolve_flow(flow, challenge_type, ceremony)
        challenge_bytes = _normalize_bytes(challenge, "challenge")
        key = (rp_id, flow_value, challenge_bytes)
        exc_type = (
            InvalidRegistrationResponse
            if flow_value == ChallengeFlow.REGISTRATION
            else InvalidAuthenticationResponse
        )

        with self._lock:
            now = self._clock()
            self._purge_expired(now)

            entry = self._entries.get(key)

            if entry is None:
                raise exc_type("Challenge was not registered for this ceremony or has expired")

            if entry.claimed_by is not None:
                raise exc_type("Challenge is already being verified concurrently")

            if flow_value == ChallengeFlow.REGISTRATION:
                if user_id is None:
                    raise exc_type(
                        "expected_user_id is required when verifying against a challenge registry"
                    )
                try:
                    user_id_bytes = _normalize_bytes(user_id, "expected_user_id")
                except ValueError as exc:
                    raise exc_type(str(exc)) from exc
                if user_id_bytes != entry.user_id:
                    raise exc_type("Challenge was registered for a different user")

            if entry.allowed_credential_ids is not None:
                try:
                    credential_id_bytes = (
                        None if credential_id is None else _normalize_credential_id(credential_id)
                    )
                except ValueError as exc:
                    raise exc_type(str(exc)) from exc

                if credential_id_bytes not in entry.allowed_credential_ids:
                    raise exc_type(
                        "Credential ID was not included in allow_credentials for this challenge"
                    )

            token = object()
            entry.claimed_by = token
            return ChallengeRegistryClaim(self, key, token)

    def consume(
        self,
        challenge: bytes,
        rp_id: str,
        flow: Optional[Union[ChallengeFlow, str]] = None,
        user_id: Optional[bytes] = None,
        credential_id: Optional[bytes] = None,
        *,
        challenge_type: Optional[Union[ChallengeFlow, str]] = None,
        ceremony: Optional[Union[ChallengeFlow, str]] = None,
    ) -> None:
        """Claim and immediately consume a challenge without running a verification.

        Mostly useful for callers that perform verification themselves. Raises the same exceptions
        as `claim()`.
        """
        claim = self.claim(
            challenge,
            rp_id,
            flow,
            user_id=user_id,
            credential_id=credential_id,
            challenge_type=challenge_type,
            ceremony=ceremony,
        )
        claim.consume()

    def check(
        self,
        challenge: bytes,
        rp_id: str,
        flow: Optional[Union[ChallengeFlow, str]] = None,
        user_id: Optional[bytes] = None,
        credential_id: Optional[bytes] = None,
        *,
        challenge_type: Optional[Union[ChallengeFlow, str]] = None,
        ceremony: Optional[Union[ChallengeFlow, str]] = None,
    ) -> None:
        """Validate a challenge without consuming it.

        Raises the same exceptions as `claim()`, but releases the claim immediately so a later
        verification may still use the challenge.
        """
        claim = self.claim(
            challenge,
            rp_id,
            flow,
            user_id=user_id,
            credential_id=credential_id,
            challenge_type=challenge_type,
            ceremony=ceremony,
        )
        claim.release()

    def is_registered(
        self,
        challenge: bytes,
        rp_id: str,
        flow: Optional[Union[ChallengeFlow, str]] = None,
        *,
        challenge_type: Optional[Union[ChallengeFlow, str]] = None,
        ceremony: Optional[Union[ChallengeFlow, str]] = None,
    ) -> bool:
        """Return whether an unexpired entry exists for this challenge, RP, and ceremony."""
        flow_value = _resolve_flow(flow, challenge_type, ceremony)
        challenge_bytes = _normalize_bytes(challenge, "challenge")
        key = (rp_id, flow_value, challenge_bytes)

        with self._lock:
            self._purge_expired(self._clock())
            return key in self._entries

    def _release(self, key: Tuple[str, ChallengeFlow, bytes], token: object) -> None:
        with self._lock:
            entry = self._entries.get(key)
            if entry is not None and entry.claimed_by is token:
                entry.claimed_by = None

    def _consume(self, key: Tuple[str, ChallengeFlow, bytes], token: object) -> None:
        with self._lock:
            entry = self._entries.get(key)
            if entry is not None and entry.claimed_by is token:
                del self._entries[key]

    def _purge_expired(self, now: float) -> None:
        expired_keys = [
            key
            for key, entry in self._entries.items()
            if entry.expires_at is not None and entry.expires_at <= now
        ]
        for key in expired_keys:
            del self._entries[key]


def _resolve_flow(
    flow: Optional[Union[ChallengeFlow, str]],
    challenge_type: Optional[Union[ChallengeFlow, str]],
    ceremony: Optional[Union[ChallengeFlow, str]],
) -> ChallengeFlow:
    for candidate in (flow, challenge_type, ceremony):
        if candidate is not None:
            if isinstance(candidate, ChallengeFlow):
                return candidate
            try:
                return ChallengeFlow(candidate)
            except ValueError as exc:
                raise ValueError(f"Unknown challenge flow: {candidate}") from exc

    raise ValueError("flow is required (registration or authentication)")


def _normalize_bytes(value: bytes, name: str) -> bytes:
    if not isinstance(value, bytes):
        raise ValueError(f"{name} must be bytes")
    return bytes(value)


def _normalize_credential_id(value: object) -> bytes:
    """Accept either raw credential ID bytes or a descriptor with an `id` attribute."""
    if isinstance(value, bytes):
        return bytes(value)

    descriptor_id = getattr(value, "id", None)
    if isinstance(descriptor_id, bytes):
        return bytes(descriptor_id)

    raise ValueError("allow_credentials must contain bytes or credential descriptors")
