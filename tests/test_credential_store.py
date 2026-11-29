import threading
from unittest import TestCase
from unittest.mock import patch

from webauthn import (
    CredentialStore,
    generate_authentication_options,
    generate_registration_options,
    verify_authentication_response,
    verify_registration_response,
)
from webauthn.helpers import base64url_to_bytes
from webauthn.helpers.challenge_registry import ChallengeFlow, ChallengeRegistry
from webauthn.helpers.exceptions import (
    CredentialAlreadyRegistered,
    CredentialInUse,
    CredentialNotFound,
    CredentialRevoked,
    InvalidAuthenticationOptions,
    InvalidAuthenticationResponse,
    InvalidRegistrationResponse,
    NoUsableCredentials,
    SignCountReplay,
)
from webauthn.helpers.structs import PublicKeyCredentialDescriptor

# Reuse the exact registration, authentication, and challenge fixtures that exercise the
# verifiers in the rest of the suite
from tests.test_challenge_registry import (
    AUTHENTICATION_CHALLENGE,
    AUTHENTICATION_CREDENTIAL,
    AUTHENTICATION_CREDENTIAL_ID,
    AUTHENTICATION_ORIGIN,
    AUTHENTICATION_PUBLIC_KEY,
    AUTHENTICATION_RP_ID,
    REGISTRATION_CHALLENGE,
    REGISTRATION_CREDENTIAL,
    REGISTRATION_ORIGIN,
    REGISTRATION_RP_ID,
    REGISTRATION_USER_ID,
)

# userHandle carried by the authentication fixture, decoded the same way the verifier decodes it
AUTHENTICATION_USER_ID = base64url_to_bytes(
    "T1RWa1l6VXdPRFV0WW1NNVlTMDBOVEkxTFRnd056Z3RabVZpWVdZNFpEVm1ZMk5p"
)

OTHER_USER_ID = b"some-other-user"
UNREGISTERED_CREDENTIAL_ID = b"never-registered-credential"


def make_store() -> CredentialStore:
    store = CredentialStore()
    # The authentication fixture has no attestation fixture in the repo, so seed its credential
    # directly with the initial zero signature counter a fresh registration would store
    store.register(
        rp_id=AUTHENTICATION_RP_ID,
        credential_id=AUTHENTICATION_CREDENTIAL_ID,
        user_id=AUTHENTICATION_USER_ID,
        credential_public_key=AUTHENTICATION_PUBLIC_KEY,
        sign_count=0,
    )
    return store


def verify_registration_with_store(
    store: CredentialStore,
    *,
    user_id: bytes = REGISTRATION_USER_ID,
    challenge: bytes = REGISTRATION_CHALLENGE,
) -> object:
    return verify_registration_response(
        credential=REGISTRATION_CREDENTIAL,
        expected_challenge=challenge,
        expected_rp_id=REGISTRATION_RP_ID,
        expected_origin=REGISTRATION_ORIGIN,
        expected_user_id=user_id,
        credential_store=store,
    )


def verify_authentication_with_store(
    store: CredentialStore,
    *,
    user_id: bytes = AUTHENTICATION_USER_ID,
    challenge: bytes = AUTHENTICATION_CHALLENGE,
    credential: object = AUTHENTICATION_CREDENTIAL,
    challenge_registry: object = None,
) -> object:
    kwargs = {}
    if challenge_registry is not None:
        kwargs["challenge_registry"] = challenge_registry
    return verify_authentication_response(
        credential=credential,
        expected_challenge=challenge,
        expected_rp_id=AUTHENTICATION_RP_ID,
        expected_origin=AUTHENTICATION_ORIGIN,
        expected_user_id=user_id,
        credential_store=store,
        **kwargs,
    )


class TestCredentialStoreRegistration(TestCase):
    def test_stores_verified_credential_with_user_key_and_counter(self) -> None:
        store = CredentialStore()
        verification = verify_registration_with_store(store)

        stored = store.get(REGISTRATION_RP_ID, verification.credential_id)
        self.assertEqual(stored.user_id, REGISTRATION_USER_ID)
        self.assertEqual(
            stored.credential_public_key, verification.credential_public_key
        )
        self.assertEqual(stored.sign_count, verification.sign_count)
        self.assertEqual(stored.sign_count, 23)
        self.assertFalse(stored.revoked)
        self.assertEqual(len(store), 1)
        self.assertTrue(store.is_active(REGISTRATION_RP_ID, verification.credential_id))

    def test_requires_user_id(self) -> None:
        store = CredentialStore()
        with self.assertRaisesRegex(InvalidRegistrationResponse, "expected_user_id"):
            verify_registration_response(
                credential=REGISTRATION_CREDENTIAL,
                expected_challenge=REGISTRATION_CHALLENGE,
                expected_rp_id=REGISTRATION_RP_ID,
                expected_origin=REGISTRATION_ORIGIN,
                credential_store=store,
            )

        # Nothing was stored
        self.assertEqual(len(store), 0)

    def test_pair_can_only_be_registered_once(self) -> None:
        store = CredentialStore()
        verify_registration_with_store(store)

        with self.assertRaises(CredentialAlreadyRegistered):
            verify_registration_with_store(store)

        self.assertEqual(len(store), 1)

    def test_pair_cannot_be_registered_again_after_revocation(self) -> None:
        store = CredentialStore()
        verification = verify_registration_with_store(store)
        store.revoke(REGISTRATION_RP_ID, verification.credential_id)

        with self.assertRaises(CredentialAlreadyRegistered):
            verify_registration_with_store(store)

        self.assertTrue(
            store.is_revoked(REGISTRATION_RP_ID, verification.credential_id)
        )

    def test_failed_verification_does_not_store_credential(self) -> None:
        store = CredentialStore()
        with self.assertRaises(InvalidRegistrationResponse):
            verify_registration_with_store(store, challenge=b"wrong-challenge")

        self.assertEqual(len(store), 0)
        # The reservation was released, so the same key can still register successfully
        verify_registration_with_store(store)
        self.assertEqual(len(store), 1)

    def test_registration_isolated_by_rp_id(self) -> None:
        store = CredentialStore()
        verification = verify_registration_with_store(store)
        with self.assertRaises(CredentialNotFound):
            store.get("other.example.com", verification.credential_id)


class TestCredentialStoreAuthenticationOptions(TestCase):
    def test_lists_only_active_credentials_of_user_for_rp(self) -> None:
        store = make_store()
        # A second user with their own credential must not appear in the options
        store.register(
            rp_id=AUTHENTICATION_RP_ID,
            credential_id=b"other-users-credential",
            user_id=OTHER_USER_ID,
            credential_public_key=AUTHENTICATION_PUBLIC_KEY,
            sign_count=0,
        )
        # A credential for the same user under another RP must not appear either
        store.register(
            rp_id="other.example.com",
            credential_id=b"another-rp-credential",
            user_id=AUTHENTICATION_USER_ID,
            credential_public_key=AUTHENTICATION_PUBLIC_KEY,
            sign_count=0,
        )

        options = generate_authentication_options(
            rp_id=AUTHENTICATION_RP_ID,
            challenge=AUTHENTICATION_CHALLENGE,
            user_id=AUTHENTICATION_USER_ID,
            credential_store=store,
        )

        self.assertEqual(
            [descriptor.id for descriptor in options.allow_credentials],
            [AUTHENTICATION_CREDENTIAL_ID],
        )

    def test_requires_user_id(self) -> None:
        store = make_store()
        with self.assertRaisesRegex(ValueError, "user_id"):
            generate_authentication_options(
                rp_id=AUTHENTICATION_RP_ID,
                credential_store=store,
            )

    def test_rejects_when_user_has_no_credential(self) -> None:
        store = make_store()
        with self.assertRaises(NoUsableCredentials):
            generate_authentication_options(
                rp_id=AUTHENTICATION_RP_ID,
                user_id=OTHER_USER_ID,
                credential_store=store,
            )

    def test_allow_credentials_narrows_the_store_list(self) -> None:
        store = make_store()
        second_credential_id = b"second-credential-of-user"
        store.register(
            rp_id=AUTHENTICATION_RP_ID,
            credential_id=second_credential_id,
            user_id=AUTHENTICATION_USER_ID,
            credential_public_key=AUTHENTICATION_PUBLIC_KEY,
            sign_count=0,
        )

        options = generate_authentication_options(
            rp_id=AUTHENTICATION_RP_ID,
            user_id=AUTHENTICATION_USER_ID,
            credential_store=store,
            allow_credentials=[PublicKeyCredentialDescriptor(id=second_credential_id)],
        )
        self.assertEqual(
            [descriptor.id for descriptor in options.allow_credentials],
            [second_credential_id],
        )

        # Raw bytes are accepted too
        options = generate_authentication_options(
            rp_id=AUTHENTICATION_RP_ID,
            user_id=AUTHENTICATION_USER_ID,
            credential_store=store,
            allow_credentials=[AUTHENTICATION_CREDENTIAL_ID],
        )
        self.assertEqual(
            [descriptor.id for descriptor in options.allow_credentials],
            [AUTHENTICATION_CREDENTIAL_ID],
        )

    def test_refuses_issuance_when_allow_list_filters_everything_out(self) -> None:
        store = make_store()
        with self.assertRaises(NoUsableCredentials):
            generate_authentication_options(
                rp_id=AUTHENTICATION_RP_ID,
                user_id=AUTHENTICATION_USER_ID,
                credential_store=store,
                allow_credentials=[
                    PublicKeyCredentialDescriptor(id=UNREGISTERED_CREDENTIAL_ID)
                ],
            )

    def test_revoked_credential_disappears_from_options(self) -> None:
        store = make_store()
        store.revoke(AUTHENTICATION_RP_ID, AUTHENTICATION_CREDENTIAL_ID)

        with self.assertRaises(NoUsableCredentials):
            generate_authentication_options(
                rp_id=AUTHENTICATION_RP_ID,
                user_id=AUTHENTICATION_USER_ID,
                credential_store=store,
            )

    def test_no_usable_credentials_is_an_options_exception(self) -> None:
        store = make_store()
        store.revoke(AUTHENTICATION_RP_ID, AUTHENTICATION_CREDENTIAL_ID)
        with self.assertRaises(InvalidAuthenticationOptions):
            generate_authentication_options(
                rp_id=AUTHENTICATION_RP_ID,
                user_id=AUTHENTICATION_USER_ID,
                credential_store=store,
            )

    def test_does_not_register_challenge_when_issuance_is_refused(self) -> None:
        store = make_store()
        challenge_registry = ChallengeRegistry()
        with self.assertRaises(NoUsableCredentials):
            generate_authentication_options(
                rp_id=AUTHENTICATION_RP_ID,
                user_id=OTHER_USER_ID,
                challenge=AUTHENTICATION_CHALLENGE,
                credential_store=store,
                challenge_registry=challenge_registry,
            )

        self.assertFalse(
            challenge_registry.is_registered(
                AUTHENTICATION_CHALLENGE,
                AUTHENTICATION_RP_ID,
                ChallengeFlow.AUTHENTICATION,
            )
        )


class TestCredentialStoreAuthentication(TestCase):
    def test_verifies_with_stored_public_key_and_writes_new_counter(self) -> None:
        store = make_store()
        verification = verify_authentication_with_store(store)

        self.assertEqual(verification.credential_id, AUTHENTICATION_CREDENTIAL_ID)
        self.assertEqual(verification.new_sign_count, 1)
        self.assertEqual(
            store.get(AUTHENTICATION_RP_ID, AUTHENTICATION_CREDENTIAL_ID).sign_count, 1
        )

    def test_requires_user_id(self) -> None:
        store = make_store()
        with self.assertRaisesRegex(InvalidAuthenticationResponse, "expected_user_id"):
            verify_authentication_response(
                credential=AUTHENTICATION_CREDENTIAL,
                expected_challenge=AUTHENTICATION_CHALLENGE,
                expected_rp_id=AUTHENTICATION_RP_ID,
                expected_origin=AUTHENTICATION_ORIGIN,
                credential_store=store,
            )

    def test_user_handle_must_match_when_present(self) -> None:
        store = make_store()
        with self.assertRaisesRegex(InvalidAuthenticationResponse, "userHandle"):
            verify_authentication_with_store(store, user_id=OTHER_USER_ID)

        # The failed attempt left the counter untouched
        self.assertEqual(
            store.get(AUTHENTICATION_RP_ID, AUTHENTICATION_CREDENTIAL_ID).sign_count, 0
        )

    def test_credential_must_belong_to_the_user(self) -> None:
        store = make_store()
        # The same credential ID under another RP is a different store key. Strip the fixture's
        # userHandle so the failure is the store lookup rather than the userHandle equality check
        from webauthn.helpers import parse_authentication_credential_json
        import json

        credential_dict = json.loads(AUTHENTICATION_CREDENTIAL)
        credential_dict["response"].pop("userHandle")
        credential = parse_authentication_credential_json(credential_dict)

        with self.assertRaises(CredentialNotFound):
            verify_authentication_with_store(
                store, user_id=OTHER_USER_ID, credential=credential
            )

    def test_zero_counter_against_zero_stored_counter_passes(self) -> None:
        # Drive the store directly to prove the (0, 0) allowance and that strict increase applies
        # as soon as either counter is non-zero
        store = make_store()
        authentication = store.begin_authentication(
            rp_id=AUTHENTICATION_RP_ID,
            credential_id=AUTHENTICATION_CREDENTIAL_ID,
            user_id=AUTHENTICATION_USER_ID,
        )
        stored = store.commit_authentication(authentication, new_sign_count=0)
        self.assertEqual(stored.sign_count, 0)

        # 0 against 0 remains acceptable on later ceremonies: the in-flight marker, not the
        # counter value, is what stops a credential being used by two ceremonies at once
        authentication = store.begin_authentication(
            rp_id=AUTHENTICATION_RP_ID,
            credential_id=AUTHENTICATION_CREDENTIAL_ID,
            user_id=AUTHENTICATION_USER_ID,
        )
        stored = store.commit_authentication(authentication, new_sign_count=0)
        self.assertEqual(stored.sign_count, 0)

        # Once the stored counter is positive, a zero response is a replay
        authentication = store.begin_authentication(
            rp_id=AUTHENTICATION_RP_ID,
            credential_id=AUTHENTICATION_CREDENTIAL_ID,
            user_id=AUTHENTICATION_USER_ID,
        )
        stored = store.commit_authentication(authentication, new_sign_count=1)
        self.assertEqual(stored.sign_count, 1)

        authentication = store.begin_authentication(
            rp_id=AUTHENTICATION_RP_ID,
            credential_id=AUTHENTICATION_CREDENTIAL_ID,
            user_id=AUTHENTICATION_USER_ID,
        )
        with self.assertRaises(SignCountReplay):
            store.commit_authentication(authentication, new_sign_count=0)
        store.abort_authentication(authentication)

    def test_same_positive_count_succeeds_only_once_even_with_new_challenge(
        self,
    ) -> None:
        store = make_store()
        # First success with the fixture: stored 0 -> response 1
        verify_authentication_with_store(store)

        # Replaying the same assertion under a different challenge cannot succeed: the verifier
        # rejects the non-incrementing counter before the store's own commit check is reached
        with (
            patch(
                "webauthn.authentication.verify_authentication_response.verify_signature"
            ),
            patch(
                "webauthn.authentication.verify_authentication_response.parse_client_data_json"
            ) as parse_client_data,
        ):
            from webauthn.helpers.structs import ClientDataType, CollectedClientData

            parse_client_data.return_value = CollectedClientData(
                type=ClientDataType.WEBAUTHN_GET,
                challenge=b"a-completely-different-challenge",
                origin=AUTHENTICATION_ORIGIN,
                cross_origin=False,
                token_binding=None,
            )
            with self.assertRaises(InvalidAuthenticationResponse):
                verify_authentication_with_store(
                    store, challenge=b"a-completely-different-challenge"
                )

        self.assertEqual(
            store.get(AUTHENTICATION_RP_ID, AUTHENTICATION_CREDENTIAL_ID).sign_count, 1
        )

        # At the store boundary the same replayed positive count is itself a counter replay,
        # independent of which challenge the ceremony used
        authentication = store.begin_authentication(
            rp_id=AUTHENTICATION_RP_ID,
            credential_id=AUTHENTICATION_CREDENTIAL_ID,
            user_id=AUTHENTICATION_USER_ID,
        )
        with self.assertRaises(SignCountReplay):
            store.commit_authentication(authentication, new_sign_count=1)
        store.abort_authentication(authentication)
        self.assertEqual(
            store.get(AUTHENTICATION_RP_ID, AUTHENTICATION_CREDENTIAL_ID).sign_count, 1
        )

    def test_counter_must_strictly_increase(self) -> None:
        store = make_store()
        credential_id = b"counter-credential"
        store.register(
            rp_id=AUTHENTICATION_RP_ID,
            credential_id=credential_id,
            user_id=OTHER_USER_ID,
            credential_public_key=AUTHENTICATION_PUBLIC_KEY,
            sign_count=5,
        )

        authentication = store.begin_authentication(
            rp_id=AUTHENTICATION_RP_ID,
            credential_id=credential_id,
            user_id=OTHER_USER_ID,
        )
        with self.assertRaises(SignCountReplay):
            store.commit_authentication(authentication, new_sign_count=5)
        store.abort_authentication(authentication)

        authentication = store.begin_authentication(
            rp_id=AUTHENTICATION_RP_ID,
            credential_id=credential_id,
            user_id=OTHER_USER_ID,
        )
        with self.assertRaises(SignCountReplay):
            store.commit_authentication(authentication, new_sign_count=4)
        store.abort_authentication(authentication)

        authentication = store.begin_authentication(
            rp_id=AUTHENTICATION_RP_ID,
            credential_id=credential_id,
            user_id=OTHER_USER_ID,
        )
        stored = store.commit_authentication(authentication, new_sign_count=6)
        self.assertEqual(stored.sign_count, 6)

    def test_failed_signature_keeps_counter_and_releases_reservation(self) -> None:
        store = make_store()
        tampered = AUTHENTICATION_CREDENTIAL.replace(
            "iOHKX3erU5_OYP_r_9HLZ-CexCE4bQRrxM8WmuoKTDdhAnZSeTP0sjECjvjfeS8MJzN1ArmvV0H0C3yy_FdRFfcpUPZzdZ7bBcmPh1XPdxRwY747OrIzcTLTFQUPdn1U-izCZtP_78VGw9pCpdMsv4CUzZdJbEcRtQuRS03qUjqDaovoJhOqEBmxJn9Wu8tBi_Qx7A33RbYjlfyLm_EDqimzDZhyietyop6XUcpKarKqVH0M6mMrM5zTjp8xf3W7odFCadXEJg-ERZqFM0-9Uup6kJNLbr6C5J4NDYmSm3HCSA6lp2iEiMPKU8Ii7QZ61kybXLxsX4w4Dm3fOLjmDw",
            "iOHKX3erU5_OYP_r_9HLZ-CexCE4bQRrxM8WmuoKTDdhAnZSeTP0sjECjvjfeS8MJzN1ArmvV0H0C3yy_FdRFfcpUPZzdZ7bBcmPh1XPdxRwY747OrIzcTLTFQUPdn1U-izCZtP_78VGw9pCpdMsv4CUzZdJbEcRtQuRS03qUjqDaovoJhOqEBmxJn9Wu8tBi_Qx7A33RbYjlfyLm_EDqimzDZhyietyop6XUcpKarKqVH0M6mMrM5zTjp8xf3W7odFCadXEJg-ERZqFM0-9Uup6kJNLbr6C5J4NDYmSm3HCSA6lp2iEiMPKU8Ii7QZ61kybXLxsX4w4Dm3fOLjmDA",
        )
        with self.assertRaises(InvalidAuthenticationResponse):
            verify_authentication_with_store(store, credential=tampered)

        # Counter unchanged and a retry can begin again
        self.assertEqual(
            store.get(AUTHENTICATION_RP_ID, AUTHENTICATION_CREDENTIAL_ID).sign_count, 0
        )
        verify_authentication_with_store(store)

    def test_revocation_before_begin_fails_even_though_options_were_issued(
        self,
    ) -> None:
        store = make_store()
        generate_authentication_options(
            rp_id=AUTHENTICATION_RP_ID,
            challenge=AUTHENTICATION_CHALLENGE,
            user_id=AUTHENTICATION_USER_ID,
            credential_store=store,
        )
        # The client is still holding the options above when the key is revoked
        store.revoke(AUTHENTICATION_RP_ID, AUTHENTICATION_CREDENTIAL_ID)

        with self.assertRaises(CredentialRevoked):
            verify_authentication_with_store(store)

        self.assertTrue(
            store.is_revoked(AUTHENTICATION_RP_ID, AUTHENTICATION_CREDENTIAL_ID)
        )

    def test_revocation_during_verification_fails_the_commit(self) -> None:
        store = make_store()
        authentication = store.begin_authentication(
            rp_id=AUTHENTICATION_RP_ID,
            credential_id=AUTHENTICATION_CREDENTIAL_ID,
            user_id=AUTHENTICATION_USER_ID,
        )
        # Signature verification would be in flight here; revocation lands first
        store.revoke(AUTHENTICATION_RP_ID, AUTHENTICATION_CREDENTIAL_ID)

        with self.assertRaises(CredentialRevoked):
            store.commit_authentication(authentication, new_sign_count=1)

        # The failed commit did not move the counter or leave the credential locked
        self.assertEqual(
            store.get(AUTHENTICATION_RP_ID, AUTHENTICATION_CREDENTIAL_ID).sign_count, 0
        )
        # Restoring makes it usable again, proving no verifier token is stuck
        store.restore(AUTHENTICATION_RP_ID, AUTHENTICATION_CREDENTIAL_ID)
        verify_authentication_with_store(store)

    def test_concurrent_authentication_of_same_credential_is_rejected(self) -> None:
        store = make_store()
        first = store.begin_authentication(
            rp_id=AUTHENTICATION_RP_ID,
            credential_id=AUTHENTICATION_CREDENTIAL_ID,
            user_id=AUTHENTICATION_USER_ID,
        )

        with self.assertRaises(CredentialInUse):
            store.begin_authentication(
                rp_id=AUTHENTICATION_RP_ID,
                credential_id=AUTHENTICATION_CREDENTIAL_ID,
                user_id=AUTHENTICATION_USER_ID,
            )

        # Once the first attempt aborts, another verification can start
        store.abort_authentication(first)
        second = store.begin_authentication(
            rp_id=AUTHENTICATION_RP_ID,
            credential_id=AUTHENTICATION_CREDENTIAL_ID,
            user_id=AUTHENTICATION_USER_ID,
        )
        store.commit_authentication(second, new_sign_count=1)

    def test_other_credentials_do_not_wait_on_an_in_flight_verification(self) -> None:
        store = make_store()
        other_credential_id = b"independent-credential"
        store.register(
            rp_id=AUTHENTICATION_RP_ID,
            credential_id=other_credential_id,
            user_id=OTHER_USER_ID,
            credential_public_key=AUTHENTICATION_PUBLIC_KEY,
            sign_count=0,
        )

        # Hold one credential mid-verification...
        held = store.begin_authentication(
            rp_id=AUTHENTICATION_RP_ID,
            credential_id=AUTHENTICATION_CREDENTIAL_ID,
            user_id=AUTHENTICATION_USER_ID,
        )

        # ...and revoke it while held; the unrelated credential must remain fully usable
        store.revoke(AUTHENTICATION_RP_ID, AUTHENTICATION_CREDENTIAL_ID)
        other = store.begin_authentication(
            rp_id=AUTHENTICATION_RP_ID,
            credential_id=other_credential_id,
            user_id=OTHER_USER_ID,
        )
        stored = store.commit_authentication(other, new_sign_count=2)
        self.assertEqual(stored.sign_count, 2)

        with self.assertRaises(CredentialRevoked):
            store.commit_authentication(held, new_sign_count=1)
        store.abort_authentication(held)

    def test_unknown_credential_rejected(self) -> None:
        store = make_store()
        with self.assertRaises(CredentialNotFound):
            store.begin_authentication(
                rp_id=AUTHENTICATION_RP_ID,
                credential_id=UNREGISTERED_CREDENTIAL_ID,
                user_id=AUTHENTICATION_USER_ID,
            )

    def test_revoke_unknown_credential_raises(self) -> None:
        store = make_store()
        with self.assertRaises(CredentialNotFound):
            store.revoke(AUTHENTICATION_RP_ID, UNREGISTERED_CREDENTIAL_ID)

    def test_store_exceptions_are_verification_exceptions(self) -> None:
        for error in (
            CredentialNotFound(),
            CredentialRevoked(),
            CredentialInUse(),
            SignCountReplay(),
        ):
            self.assertIsInstance(error, InvalidAuthenticationResponse)
        self.assertIsInstance(
            CredentialAlreadyRegistered(), InvalidRegistrationResponse
        )


class TestCredentialStoreWithChallengeRegistry(TestCase):
    def test_successful_registration_commits_credential_and_consumes_challenge(
        self,
    ) -> None:
        store = CredentialStore()
        challenge_registry = ChallengeRegistry()
        generate_registration_options(
            rp_id=REGISTRATION_RP_ID,
            rp_name="Example Co",
            user_name="lee",
            user_id=REGISTRATION_USER_ID,
            challenge=REGISTRATION_CHALLENGE,
            challenge_registry=challenge_registry,
        )

        verification = verify_registration_response(
            credential=REGISTRATION_CREDENTIAL,
            expected_challenge=REGISTRATION_CHALLENGE,
            expected_rp_id=REGISTRATION_RP_ID,
            expected_origin=REGISTRATION_ORIGIN,
            expected_user_id=REGISTRATION_USER_ID,
            credential_store=store,
            challenge_registry=challenge_registry,
        )

        self.assertEqual(
            store.get(REGISTRATION_RP_ID, verification.credential_id).user_id,
            REGISTRATION_USER_ID,
        )
        self.assertFalse(
            challenge_registry.is_registered(
                REGISTRATION_CHALLENGE,
                REGISTRATION_RP_ID,
                ChallengeFlow.REGISTRATION,
            )
        )

    def test_failed_registration_writes_nothing_and_keeps_challenge(self) -> None:
        store = CredentialStore()
        challenge_registry = ChallengeRegistry()
        generate_registration_options(
            rp_id=REGISTRATION_RP_ID,
            rp_name="Example Co",
            user_name="lee",
            user_id=REGISTRATION_USER_ID,
            challenge=REGISTRATION_CHALLENGE,
            challenge_registry=challenge_registry,
        )

        with self.assertRaises(InvalidRegistrationResponse):
            verify_registration_response(
                credential=REGISTRATION_CREDENTIAL,
                expected_challenge=b"wrong-challenge",
                expected_rp_id=REGISTRATION_RP_ID,
                expected_origin=REGISTRATION_ORIGIN,
                expected_user_id=REGISTRATION_USER_ID,
                credential_store=store,
                challenge_registry=challenge_registry,
            )

        self.assertEqual(len(store), 0)
        self.assertTrue(
            challenge_registry.is_registered(
                REGISTRATION_CHALLENGE,
                REGISTRATION_RP_ID,
                ChallengeFlow.REGISTRATION,
            )
        )

    def test_successful_authentication_commits_counter_and_consumes_challenge(
        self,
    ) -> None:
        store = make_store()
        challenge_registry = ChallengeRegistry()
        generate_authentication_options(
            rp_id=AUTHENTICATION_RP_ID,
            challenge=AUTHENTICATION_CHALLENGE,
            user_id=AUTHENTICATION_USER_ID,
            credential_store=store,
            challenge_registry=challenge_registry,
        )

        verify_authentication_with_store(store, challenge_registry=challenge_registry)

        self.assertEqual(
            store.get(AUTHENTICATION_RP_ID, AUTHENTICATION_CREDENTIAL_ID).sign_count, 1
        )
        self.assertFalse(
            challenge_registry.is_registered(
                AUTHENTICATION_CHALLENGE,
                AUTHENTICATION_RP_ID,
                ChallengeFlow.AUTHENTICATION,
            )
        )

    def test_failed_authentication_keeps_counter_and_challenge(self) -> None:
        store = make_store()
        challenge_registry = ChallengeRegistry()
        generate_authentication_options(
            rp_id=AUTHENTICATION_RP_ID,
            challenge=AUTHENTICATION_CHALLENGE,
            user_id=AUTHENTICATION_USER_ID,
            credential_store=store,
            challenge_registry=challenge_registry,
        )

        with self.assertRaises(InvalidAuthenticationResponse):
            verify_authentication_with_store(store, user_id=OTHER_USER_ID)

        self.assertEqual(
            store.get(AUTHENTICATION_RP_ID, AUTHENTICATION_CREDENTIAL_ID).sign_count, 0
        )
        self.assertTrue(
            challenge_registry.is_registered(
                AUTHENTICATION_CHALLENGE,
                AUTHENTICATION_RP_ID,
                ChallengeFlow.AUTHENTICATION,
            )
        )

    def test_revocation_during_verification_consumes_nothing(self) -> None:
        store = make_store()
        challenge_registry = ChallengeRegistry()
        generate_authentication_options(
            rp_id=AUTHENTICATION_RP_ID,
            challenge=AUTHENTICATION_CHALLENGE,
            user_id=AUTHENTICATION_USER_ID,
            credential_store=store,
            challenge_registry=challenge_registry,
        )

        # Simulate the window in which signature verification is running
        challenge_claim = challenge_registry.claim(
            AUTHENTICATION_CHALLENGE,
            AUTHENTICATION_RP_ID,
            ChallengeFlow.AUTHENTICATION,
            credential_id=AUTHENTICATION_CREDENTIAL_ID,
        )
        authentication = store.begin_authentication(
            rp_id=AUTHENTICATION_RP_ID,
            credential_id=AUTHENTICATION_CREDENTIAL_ID,
            user_id=AUTHENTICATION_USER_ID,
        )
        store.revoke(AUTHENTICATION_RP_ID, AUTHENTICATION_CREDENTIAL_ID)

        with self.assertRaises(CredentialRevoked):
            store.commit_authentication(authentication, new_sign_count=1)
        store.abort_authentication(authentication)
        challenge_claim.release()

        # Both pieces of state remain as they were before the attempt
        self.assertEqual(
            store.get(AUTHENTICATION_RP_ID, AUTHENTICATION_CREDENTIAL_ID).sign_count, 0
        )
        self.assertTrue(
            challenge_registry.is_registered(
                AUTHENTICATION_CHALLENGE,
                AUTHENTICATION_RP_ID,
                ChallengeFlow.AUTHENTICATION,
            )
        )

    def test_challenge_expiry_still_applies(self) -> None:
        now = [0.0]
        store = make_store()
        challenge_registry = ChallengeRegistry(ttl=10, clock=lambda: now[0])
        generate_authentication_options(
            rp_id=AUTHENTICATION_RP_ID,
            challenge=AUTHENTICATION_CHALLENGE,
            user_id=AUTHENTICATION_USER_ID,
            credential_store=store,
            challenge_registry=challenge_registry,
        )

        now[0] = 11.0
        with self.assertRaises(InvalidAuthenticationResponse):
            verify_authentication_with_store(
                store, challenge_registry=challenge_registry
            )

        # The expired challenge was not consumed and the stored counter never moved
        self.assertEqual(
            store.get(AUTHENTICATION_RP_ID, AUTHENTICATION_CREDENTIAL_ID).sign_count, 0
        )
        self.assertEqual(len(challenge_registry), 0)


class TestCredentialStoreThreading(TestCase):
    def test_revocation_races_verification_with_deterministic_winner(self) -> None:
        # Drive the exact race the store is designed for: the verifier holds its reservation
        # while another thread revokes the credential
        store = make_store()
        errors = []

        def verify() -> None:
            authentication = store.begin_authentication(
                rp_id=AUTHENTICATION_RP_ID,
                credential_id=AUTHENTICATION_CREDENTIAL_ID,
                user_id=AUTHENTICATION_USER_ID,
            )
            started.set()
            proceed.wait(2)
            try:
                store.commit_authentication(authentication, new_sign_count=1)
            except CredentialRevoked as exc:
                errors.append(exc)
            finally:
                store.abort_authentication(authentication)

        started = threading.Event()
        proceed = threading.Event()
        verifier = threading.Thread(target=verify)
        verifier.start()
        self.assertTrue(started.wait(2))

        store.revoke(AUTHENTICATION_RP_ID, AUTHENTICATION_CREDENTIAL_ID)
        proceed.set()
        verifier.join(2)

        self.assertEqual(len(errors), 1)
        self.assertEqual(
            store.get(AUTHENTICATION_RP_ID, AUTHENTICATION_CREDENTIAL_ID).sign_count, 0
        )

    def test_parallel_verifications_of_different_credentials_both_succeed(self) -> None:
        store = make_store()
        second_credential_id = b"parallel-credential"
        store.register(
            rp_id=AUTHENTICATION_RP_ID,
            credential_id=second_credential_id,
            user_id=OTHER_USER_ID,
            credential_public_key=AUTHENTICATION_PUBLIC_KEY,
            sign_count=0,
        )
        barrier = threading.Barrier(2)
        results = []

        def run(credential_id: bytes, user_id: bytes, new_count: int) -> None:
            authentication = store.begin_authentication(
                rp_id=AUTHENTICATION_RP_ID,
                credential_id=credential_id,
                user_id=user_id,
            )
            barrier.wait(2)
            stored = store.commit_authentication(
                authentication, new_sign_count=new_count
            )
            results.append(stored.credential_id)

        threads = [
            threading.Thread(
                target=run,
                args=(AUTHENTICATION_CREDENTIAL_ID, AUTHENTICATION_USER_ID, 1),
            ),
            threading.Thread(target=run, args=(second_credential_id, OTHER_USER_ID, 3)),
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(2)

        self.assertEqual(
            sorted(results),
            sorted([AUTHENTICATION_CREDENTIAL_ID, second_credential_id]),
        )


class TestCredentialStoreBackwardCompatibility(TestCase):
    def test_calls_without_store_are_unchanged(self) -> None:
        # No store: the explicit public key/counter arguments remain required and work as before,
        # including repeated verifications of the same assertion
        for _ in range(2):
            verification = verify_authentication_response(
                credential=AUTHENTICATION_CREDENTIAL,
                expected_challenge=AUTHENTICATION_CHALLENGE,
                expected_rp_id=AUTHENTICATION_RP_ID,
                expected_origin=AUTHENTICATION_ORIGIN,
                credential_public_key=AUTHENTICATION_PUBLIC_KEY,
                credential_current_sign_count=0,
            )
            self.assertEqual(verification.new_sign_count, 1)

    def test_missing_key_arguments_without_store_raise(self) -> None:
        with self.assertRaisesRegex(
            InvalidAuthenticationResponse, "credential_public_key"
        ):
            verify_authentication_response(
                credential=AUTHENTICATION_CREDENTIAL,
                expected_challenge=AUTHENTICATION_CHALLENGE,
                expected_rp_id=AUTHENTICATION_RP_ID,
                expected_origin=AUTHENTICATION_ORIGIN,
            )

    def test_options_without_store_keep_passing_allow_list_through(self) -> None:
        descriptor = PublicKeyCredentialDescriptor(id=AUTHENTICATION_CREDENTIAL_ID)
        options = generate_authentication_options(
            rp_id=AUTHENTICATION_RP_ID,
            challenge=AUTHENTICATION_CHALLENGE,
            allow_credentials=[descriptor],
        )
        self.assertEqual(options.allow_credentials, [descriptor])

    @patch("secrets.token_bytes")
    def test_generated_challenges_still_work(self, token_bytes_mock) -> None:
        token_bytes_mock.return_value = b"generated-challenge"
        store = make_store()
        options = generate_authentication_options(
            rp_id=AUTHENTICATION_RP_ID,
            user_id=AUTHENTICATION_USER_ID,
            credential_store=store,
        )
        self.assertEqual(options.challenge, b"generated-challenge")
