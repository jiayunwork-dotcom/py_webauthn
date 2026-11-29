from dataclasses import dataclass
import hashlib
from typing import Any, Dict, List, Optional, Union

from cryptography.exceptions import InvalidSignature

from webauthn.helpers import (
    bytes_to_base64url,
    byteslike_to_bytes,
    decode_credential_public_key,
    decoded_public_key_to_cryptography,
    parse_authenticator_data,
    parse_backup_flags,
    parse_client_data_json,
    parse_authentication_credential_json,
    verify_signature,
)
from webauthn.helpers.challenge_registry import ChallengeFlow, ChallengeRegistry
from webauthn.helpers.credential_store import CredentialAuthentication, CredentialStore
from webauthn.helpers.exceptions import InvalidAuthenticationResponse
from webauthn.helpers.structs import (
    AuthenticationCredential,
    ClientDataType,
    CredentialDeviceType,
    PublicKeyCredentialType,
    TokenBindingStatus,
)


@dataclass
class VerifiedAuthentication:
    """
    Information about a verified authentication of which an RP can make use
    """

    credential_id: bytes
    new_sign_count: int
    credential_device_type: CredentialDeviceType
    credential_backed_up: bool
    user_verified: bool


expected_token_binding_statuses = [
    TokenBindingStatus.SUPPORTED,
    TokenBindingStatus.PRESENT,
]


def verify_authentication_response(
    *,
    credential: Union[str, Dict[str, Any], AuthenticationCredential],
    expected_challenge: bytes,
    expected_rp_id: str,
    expected_origin: Union[str, List[str]],
    credential_public_key: Optional[bytes] = None,
    credential_current_sign_count: Optional[int] = None,
    require_user_verification: bool = False,
    challenge_registry: Optional[ChallengeRegistry] = None,
    registry: Optional[ChallengeRegistry] = None,
    credential_store: Optional[CredentialStore] = None,
    expected_user_id: Optional[bytes] = None,
    user_id: Optional[bytes] = None,
) -> VerifiedAuthentication:
    """Verify a response from navigator.credentials.get()

    Args:
        - `credential`: The value returned from `navigator.credentials.get()`. Can be either a
          stringified JSON object, a plain dict, or an instance of AuthenticationCredential
        - `expected_challenge`: The challenge passed to the authenticator within the preceding
          authentication options.
        - `expected_rp_id`: The Relying Party's unique identifier as specified in the preceding
          authentication options.
        - `expected_origin`: The domain, with HTTP protocol (e.g. "https://domain.here"), on which
          the authentication ceremony should have occurred.
        - `credential_public_key`: The public key for the credential's ID as provided in a
          preceding authenticator registration ceremony. Required unless `credential_store` is
          provided, in which case the store's copy of the active credential's public key is used.
        - `credential_current_sign_count`: The current known number of times the authenticator was
          used. Required unless `credential_store` is provided, in which case the counter stored
          for the active credential is authoritative.
        - (optional) `require_user_verification`: Whether or not to require that the authenticator
          verified the user.
        - (optional) `challenge_registry`: A `ChallengeRegistry` shared with
          `generate_authentication_options()`. When provided, the challenge must have been
          registered for this RP and the authentication flow by the options this response answers,
          the credential ID must be one of the options' `allow_credentials` when any were
          specified, and the challenge is consumed by a successful verification. Concurrent
          verifications of the same challenge will fail with `InvalidAuthenticationResponse`
          until one releases or consumes it.
        - (optional) `credential_store`: A `CredentialStore` shared with the other ceremonies.
          When provided, `expected_user_id` is required, a non-empty `userHandle` in the response
          must match it, and signature verification uses the public key of the user's active
          stored credential. The stored signature counter is authoritative: a zero response count
          against a zero stored count is accepted, otherwise the response count must be strictly
          greater than what the store held when this authentication became active. The new count
          is written only after success, so the same credential can complete at most one
          authentication with any given positive count, regardless of challenge. A revocation that
          lands before this call commits fails the ceremony even when options were issued or
          signature verification had already started. When a `challenge_registry` is also
          provided the counter write and the challenge consumption commit together, and a failure
          performs neither.

    Returns:
        Information about the authenticator

    Raises:
        `helpers.exceptions.InvalidAuthenticationResponse` if the response cannot be verified
    """
    if isinstance(credential, str) or isinstance(credential, dict):
        credential = parse_authentication_credential_json(credential)

    if challenge_registry is None:
        challenge_registry = registry
    if expected_user_id is None:
        expected_user_id = user_id

    if credential_store is None and (
        credential_public_key is None or credential_current_sign_count is None
    ):
        raise InvalidAuthenticationResponse(
            "credential_public_key and credential_current_sign_count are required unless a "
            "credential_store is provided"
        )

    if credential_store is not None and expected_user_id is None:
        raise InvalidAuthenticationResponse(
            "expected_user_id is required when verifying against a credential store"
        )

    claim = None
    store_authentication: Optional[CredentialAuthentication] = None
    store = credential_store

    if store is not None:
        # A non-empty userHandle must identify the user this verification is bound to
        if credential.response.user_handle is not None:
            assert expected_user_id is not None
            if bytes(credential.response.user_handle) != bytes(expected_user_id):
                raise InvalidAuthenticationResponse(
                    "Response userHandle did not match expected_user_id"
                )

    if challenge_registry is not None:
        claim = challenge_registry.claim(
            challenge=expected_challenge,
            rp_id=expected_rp_id,
            flow=ChallengeFlow.AUTHENTICATION,
            credential_id=credential.raw_id,
        )

    if store is not None:
        assert expected_user_id is not None
        try:
            store_authentication = store.begin_authentication(
                rp_id=expected_rp_id,
                credential_id=credential.raw_id,
                user_id=expected_user_id,
            )
        except BaseException:
            if claim is not None:
                claim.release()
            raise

        # The stored credential is authoritative for its public key and signature counter
        credential_public_key = store_authentication.credential.credential_public_key
        credential_current_sign_count = store_authentication.current_sign_count

    # The guard above requires these arguments when no store is supplied; a store fills them in
    if credential_public_key is None or credential_current_sign_count is None:
        raise InvalidAuthenticationResponse(
            "credential_public_key and credential_current_sign_count are required unless a "
            "credential_store is provided"
        )

    try:
        authentication = _verify_authentication_response(
            credential=credential,
            expected_challenge=expected_challenge,
            expected_rp_id=expected_rp_id,
            expected_origin=expected_origin,
            credential_public_key=credential_public_key,
            credential_current_sign_count=credential_current_sign_count,
            require_user_verification=require_user_verification,
        )
    except BaseException:
        # Verification failed: release every reservation without touching the stored counter or
        # consuming the challenge
        if store is not None and store_authentication is not None:
            store.abort_authentication(store_authentication)
        if claim is not None:
            claim.release()
        raise

    try:
        if store is not None and store_authentication is not None:
            # Re-validated against current store state: a revocation or counter replay that
            # landed while signature verification was running fails here
            store.commit_authentication(
                store_authentication,
                new_sign_count=authentication.new_sign_count,
            )
        if claim is not None:
            claim.consume()
    except BaseException:
        if store is not None and store_authentication is not None:
            store.abort_authentication(store_authentication)
        if claim is not None:
            claim.release()
        raise

    return authentication


def _verify_authentication_response(
    *,
    credential: Union[str, Dict[str, Any], AuthenticationCredential],
    expected_challenge: bytes,
    expected_rp_id: str,
    expected_origin: Union[str, List[str]],
    credential_public_key: bytes,
    credential_current_sign_count: int,
    require_user_verification: bool = False,
) -> VerifiedAuthentication:
    """Verify the response itself. Callers are responsible for any challenge registry bookkeeping."""
    if isinstance(credential, str) or isinstance(credential, dict):
        credential = parse_authentication_credential_json(credential)

    # FIDO-specific check
    if bytes_to_base64url(credential.raw_id) != credential.id:
        raise InvalidAuthenticationResponse("id and raw_id were not equivalent")

    # FIDO-specific check
    if credential.type != PublicKeyCredentialType.PUBLIC_KEY:
        raise InvalidAuthenticationResponse(
            f'Unexpected credential type "{credential.type}", expected "public-key"'
        )

    response = credential.response

    client_data_bytes = byteslike_to_bytes(response.client_data_json)
    authenticator_data_bytes = byteslike_to_bytes(response.authenticator_data)
    signature_bytes = byteslike_to_bytes(response.signature)

    try:
        client_data = parse_client_data_json(client_data_bytes)
    except Exception as exc:
        raise InvalidAuthenticationResponse(
            "clientDataJSON was malformed. See __cause__ for more info"
        ) from exc

    if client_data.type != ClientDataType.WEBAUTHN_GET:
        raise InvalidAuthenticationResponse(
            f'Unexpected client data type "{client_data.type}", expected "{ClientDataType.WEBAUTHN_GET}"'
        )

    if expected_challenge != client_data.challenge:
        raise InvalidAuthenticationResponse("Client data challenge was not expected challenge")

    if isinstance(expected_origin, str):
        if expected_origin != client_data.origin:
            raise InvalidAuthenticationResponse(
                f'Unexpected client data origin "{client_data.origin}", expected "{expected_origin}"'
            )
    else:
        try:
            expected_origin.index(client_data.origin)
        except ValueError:
            raise InvalidAuthenticationResponse(
                f'Unexpected client data origin "{client_data.origin}", expected one of {expected_origin}'
            )

    if client_data.token_binding:
        status = client_data.token_binding.status
        if status not in expected_token_binding_statuses:
            raise InvalidAuthenticationResponse(
                f'Unexpected token_binding status of "{status}", expected one of "{",".join(expected_token_binding_statuses)}"'
            )

    try:
        auth_data = parse_authenticator_data(authenticator_data_bytes)
    except Exception as exc:
        raise InvalidAuthenticationResponse(
            "authenticatorData was malformed. See __cause__ for more info"
        ) from exc

    # Generate a hash of the expected RP ID for comparison
    expected_rp_id_hash = hashlib.sha256()
    expected_rp_id_hash.update(expected_rp_id.encode("utf-8"))
    expected_rp_id_hash_bytes = expected_rp_id_hash.digest()

    if auth_data.rp_id_hash != expected_rp_id_hash_bytes:
        raise InvalidAuthenticationResponse("Unexpected RP ID hash")

    if not auth_data.flags.up:
        raise InvalidAuthenticationResponse("User was not present during authentication")

    if require_user_verification and not auth_data.flags.uv:
        raise InvalidAuthenticationResponse(
            "User verification is required but user was not verified during authentication"
        )

    if (
        auth_data.sign_count > 0 or credential_current_sign_count > 0
    ) and auth_data.sign_count <= credential_current_sign_count:
        # Require the sign count to have been incremented over what was reported by the
        # authenticator the last time this credential was used, otherwise this might be
        # a replay attack
        raise InvalidAuthenticationResponse(
            f"Response sign count of {auth_data.sign_count} was not greater than current count of {credential_current_sign_count}"
        )

    client_data_hash = hashlib.sha256()
    client_data_hash.update(client_data_bytes)
    client_data_hash_bytes = client_data_hash.digest()

    signature_base = authenticator_data_bytes + client_data_hash_bytes

    try:
        decoded_public_key = decode_credential_public_key(credential_public_key)
        crypto_public_key = decoded_public_key_to_cryptography(decoded_public_key)

        verify_signature(
            public_key=crypto_public_key,
            signature_alg=decoded_public_key.alg,
            signature=signature_bytes,
            data=signature_base,
        )
    except InvalidSignature:
        raise InvalidAuthenticationResponse("Could not verify authentication signature")

    parsed_backup_flags = parse_backup_flags(auth_data.flags)

    return VerifiedAuthentication(
        credential_id=credential.raw_id,
        new_sign_count=auth_data.sign_count,
        credential_device_type=parsed_backup_flags.credential_device_type,
        credential_backed_up=parsed_backup_flags.credential_backed_up,
        user_verified=auth_data.flags.uv,
    )
