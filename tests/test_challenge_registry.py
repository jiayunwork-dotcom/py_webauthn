import threading
from unittest import TestCase
from unittest.mock import patch

from webauthn import (
    generate_authentication_options,
    generate_registration_options,
    verify_authentication_response,
    verify_registration_response,
)
from webauthn.helpers import base64url_to_bytes
from webauthn.helpers.challenge_registry import ChallengeFlow, ChallengeRegistry
from webauthn.helpers.exceptions import (
    ChallengeRegistryFull,
    InvalidAuthenticationResponse,
    InvalidRegistrationResponse,
)
from webauthn.helpers.structs import PublicKeyCredentialDescriptor

########
# Fixtures
#
# The registration and authentication responses below come from the fixtures used by
# tests/test_verify_registration_response.py and tests/test_verify_authentication_response.py. They
# each answer one specific challenge, which has to be registered before they can be verified.
########

REGISTRATION_CHALLENGE = base64url_to_bytes(
    "TwN7n4WTyGKLc4ZY-qGsFqKnHM4nglqsyV0ICJlN2TO9XiRyFtrkaDwUvsql-gkLJXP6fnF1MlrZ53Mm4R7Cvw"
)
REGISTRATION_RP_ID = "localhost"
REGISTRATION_ORIGIN = "http://localhost:5000"
REGISTRATION_USER_ID = b"user-id-for-registration"
REGISTRATION_CREDENTIAL = """{
    "id": "9y1xA8Tmg1FEmT-c7_fvWZ_uoTuoih3OvR45_oAK-cwHWhAbXrl2q62iLVTjiyEZ7O7n-CROOY494k7Q3xrs_w",
    "rawId": "9y1xA8Tmg1FEmT-c7_fvWZ_uoTuoih3OvR45_oAK-cwHWhAbXrl2q62iLVTjiyEZ7O7n-CROOY494k7Q3xrs_w",
    "response": {
        "attestationObject": "o2NmbXRkbm9uZWdhdHRTdG10oGhhdXRoRGF0YVjESZYN5YgOjGh0NBcPZHZgW4_krrmihjLHmVzzuoMdl2NFAAAAFwAAAAAAAAAAAAAAAAAAAAAAQPctcQPE5oNRRJk_nO_371mf7qE7qIodzr0eOf6ACvnMB1oQG165dqutoi1U44shGezu5_gkTjmOPeJO0N8a7P-lAQIDJiABIVggSFbUJF-42Ug3pdM8rDRFu_N5oiVEysPDB6n66r_7dZAiWCDUVnB39FlGypL-qAoIO9xWHtJygo2jfDmHl-_eKFRLDA",
        "clientDataJSON": "eyJ0eXBlIjoid2ViYXV0aG4uY3JlYXRlIiwiY2hhbGxlbmdlIjoiVHdON240V1R5R0tMYzRaWS1xR3NGcUtuSE00bmdscXN5VjBJQ0psTjJUTzlYaVJ5RnRya2FEd1V2c3FsLWdrTEpYUDZmbkYxTWxyWjUzTW00UjdDdnciLCJvcmlnaW4iOiJodHRwOi8vbG9jYWxob3N0OjUwMDAiLCJjcm9zc09yaWdpbiI6ZmFsc2V9"
    },
    "type": "public-key",
    "clientExtensionResults": {},
    "transports": ["nfc", "usb"]
}"""

AUTHENTICATION_CHALLENGE = base64url_to_bytes(
    "iPmAi1Pp1XL6oAgq3PWZtZPnZa1zFUDoGbaQ0_KvVG1lF2s3Rt_3o4uSzccy0tmcTIpTTT4BU1T-I4maavndjQ"
)
AUTHENTICATION_RP_ID = "localhost"
AUTHENTICATION_ORIGIN = "http://localhost:5000"
AUTHENTICATION_CREDENTIAL_ID = base64url_to_bytes("ZoIKP1JQvKdrYj1bTUPJ2eTUsbLeFkv-X5xJQNr4k6s")
AUTHENTICATION_PUBLIC_KEY = base64url_to_bytes(
    "pAEDAzkBACBZAQDfV20epzvQP-HtcdDpX-cGzdOxy73WQEvsU7Dnr9UWJophEfpngouvgnRLXaEUn_d8HGkp_HIx8rrpkx4BVs6X_B6ZjhLlezjIdJbLbVeb92BaEsmNn1HW2N9Xj2QM8cH-yx28_vCjf82ahQ9gyAr552Bn96G22n8jqFRQKdVpO-f-bvpvaP3IQ9F5LCX7CUaxptgbog1SFO6FI6ob5SlVVB00lVXsaYg8cIDZxCkkENkGiFPgwEaZ7995SCbiyCpUJbMqToLMgojPkAhWeyktu7TlK6UBWdJMHc3FPAIs0lH_2_2hKS-mGI1uZAFVAfW1X-mzKL0czUm2P1UlUox7IUMBAAE"
)
AUTHENTICATION_CREDENTIAL = """{
    "id": "ZoIKP1JQvKdrYj1bTUPJ2eTUsbLeFkv-X5xJQNr4k6s",
    "rawId": "ZoIKP1JQvKdrYj1bTUPJ2eTUsbLeFkv-X5xJQNr4k6s",
    "response": {
        "authenticatorData": "SZYN5YgOjGh0NBcPZHZgW4_krrmihjLHmVzzuoMdl2MFAAAAAQ",
        "clientDataJSON": "eyJ0eXBlIjoid2ViYXV0aG4uZ2V0IiwiY2hhbGxlbmdlIjoiaVBtQWkxUHAxWEw2b0FncTNQV1p0WlBuWmExekZVRG9HYmFRMF9LdlZHMWxGMnMzUnRfM280dVN6Y2N5MHRtY1RJcFRUVDRCVTFULUk0bWFhdm5kalEiLCJvcmlnaW4iOiJodHRwOi8vbG9jYWxob3N0OjUwMDAiLCJjcm9zc09yaWdpbiI6ZmFsc2V9",
        "signature": "iOHKX3erU5_OYP_r_9HLZ-CexCE4bQRrxM8WmuoKTDdhAnZSeTP0sjECjvjfeS8MJzN1ArmvV0H0C3yy_FdRFfcpUPZzdZ7bBcmPh1XPdxRwY747OrIzcTLTFQUPdn1U-izCZtP_78VGw9pCpdMsv4CUzZdJbEcRtQuRS03qUjqDaovoJhOqEBmxJn9Wu8tBi_Qx7A33RbYjlfyLm_EDqimzDZhyietyop6XUcpKarKqVH0M6mMrM5zTjp8xf3W7odFCadXEJg-ERZqFM0-9Uup6kJNLbr6C5J4NDYmSm3HCSA6lp2iEiMPKU8Ii7QZ61kybXLxsX4w4Dm3fOLjmDw",
        "userHandle": "T1RWa1l6VXdPRFV0WW1NNVlTMDBOVEkxTFRnd056Z3RabVZpWVdZNFpEVm1ZMk5p"
    },
    "type": "public-key",
    "clientExtensionResults": {}
}"""


def verify_registration(*, registry=None, user_id=REGISTRATION_USER_ID, challenge=None):
    return verify_registration_response(
        credential=REGISTRATION_CREDENTIAL,
        expected_challenge=REGISTRATION_CHALLENGE if challenge is None else challenge,
        expected_rp_id=REGISTRATION_RP_ID,
        expected_origin=REGISTRATION_ORIGIN,
        expected_user_id=user_id,
        challenge_registry=registry,
    )


def verify_authentication(*, registry=None, challenge=None):
    return verify_authentication_response(
        credential=AUTHENTICATION_CREDENTIAL,
        expected_challenge=AUTHENTICATION_CHALLENGE if challenge is None else challenge,
        expected_rp_id=AUTHENTICATION_RP_ID,
        expected_origin=AUTHENTICATION_ORIGIN,
        credential_public_key=AUTHENTICATION_PUBLIC_KEY,
        credential_current_sign_count=0,
        **({"challenge_registry": registry} if registry is not None else {}),
    )


class TestChallengeRegistry(TestCase):
    def test_registers_and_consumes_registration_challenge(self) -> None:
        registry = ChallengeRegistry(ttl=60, capacity=10)
        generate_registration_options(
            rp_id=REGISTRATION_RP_ID,
            rp_name="Example Co",
            user_name="lee",
            user_id=REGISTRATION_USER_ID,
            challenge=REGISTRATION_CHALLENGE,
            challenge_registry=registry,
        )

        verification = verify_registration(registry=registry)

        self.assertEqual(
            verification.credential_id,
            base64url_to_bytes(
                "9y1xA8Tmg1FEmT-c7_fvWZ_uoTuoih3OvR45_oAK-cwHWhAbXrl2q62iLVTjiyEZ7O7n-CROOY494k7Q3xrs_w"
            ),
        )

        # The challenge is consumed, so replaying it fails
        with self.assertRaisesRegex(InvalidRegistrationResponse, "not registered"):
            verify_registration(registry=registry)

    def test_registers_and_consumes_authentication_challenge(self) -> None:
        registry = ChallengeRegistry(ttl=60, capacity=10)
        generate_authentication_options(
            rp_id=AUTHENTICATION_RP_ID,
            challenge=AUTHENTICATION_CHALLENGE,
            challenge_registry=registry,
        )

        verification = verify_authentication(registry=registry)

        self.assertEqual(verification.credential_id, AUTHENTICATION_CREDENTIAL_ID)

        with self.assertRaises(InvalidAuthenticationResponse):
            verify_authentication(registry=registry)

    @patch("secrets.token_bytes")
    def test_registers_generated_challenge(self, token_bytes_mock) -> None:
        token_bytes_mock.return_value = b"generated-challenge"
        registry = ChallengeRegistry()
        options = generate_authentication_options(
            rp_id=AUTHENTICATION_RP_ID,
            challenge_registry=registry,
        )

        self.assertEqual(options.challenge, b"generated-challenge")
        self.assertTrue(
            registry.is_registered(
                options.challenge, AUTHENTICATION_RP_ID, ChallengeFlow.AUTHENTICATION
            )
        )

    def test_isolates_challenges_by_flow(self) -> None:
        registry = ChallengeRegistry()

        # A registration challenge can't verify an authentication response...
        generate_registration_options(
            rp_id=REGISTRATION_RP_ID,
            rp_name="Example Co",
            user_name="lee",
            user_id=REGISTRATION_USER_ID,
            challenge=AUTHENTICATION_CHALLENGE,
            challenge_registry=registry,
        )
        with self.assertRaisesRegex(InvalidAuthenticationResponse, "not registered"):
            verify_authentication(registry=registry)

        # ...and an authentication challenge can't verify a registration response
        registry.clear()
        generate_authentication_options(
            rp_id=AUTHENTICATION_RP_ID,
            challenge=REGISTRATION_CHALLENGE,
            challenge_registry=registry,
        )
        with self.assertRaisesRegex(InvalidRegistrationResponse, "not registered"):
            verify_registration(registry=registry)

    def test_isolates_challenges_by_rp_id(self) -> None:
        registry = ChallengeRegistry()
        generate_authentication_options(
            rp_id="other.example.com",
            challenge=AUTHENTICATION_CHALLENGE,
            challenge_registry=registry,
        )

        with self.assertRaisesRegex(InvalidAuthenticationResponse, "not registered"):
            verify_authentication(registry=registry)

    def test_binds_registration_challenge_to_user_id(self) -> None:
        registry = ChallengeRegistry()
        generate_registration_options(
            rp_id=REGISTRATION_RP_ID,
            rp_name="Example Co",
            user_name="lee",
            user_id=REGISTRATION_USER_ID,
            challenge=REGISTRATION_CHALLENGE,
            challenge_registry=registry,
        )

        with self.assertRaisesRegex(InvalidRegistrationResponse, "different user"):
            verify_registration(registry=registry, user_id=b"someone-else")

        # Verification still succeeds for the right user afterwards
        verify_registration(registry=registry)

    def test_requires_expected_user_id_with_registry(self) -> None:
        registry = ChallengeRegistry()
        generate_registration_options(
            rp_id=REGISTRATION_RP_ID,
            rp_name="Example Co",
            user_name="lee",
            user_id=REGISTRATION_USER_ID,
            challenge=REGISTRATION_CHALLENGE,
            challenge_registry=registry,
        )

        with self.assertRaisesRegex(InvalidRegistrationResponse, "expected_user_id"):
            verify_registration(registry=registry, user_id=None)

        # Missing user ID must not consume the challenge
        verify_registration(registry=registry)

    def test_restricts_authentication_to_allow_credentials(self) -> None:
        registry = ChallengeRegistry()
        generate_authentication_options(
            rp_id=AUTHENTICATION_RP_ID,
            challenge=AUTHENTICATION_CHALLENGE,
            allow_credentials=[PublicKeyCredentialDescriptor(id=AUTHENTICATION_CREDENTIAL_ID)],
            challenge_registry=registry,
        )

        verify_authentication(registry=registry)

    def test_rejects_unlisted_credential_id(self) -> None:
        registry = ChallengeRegistry()
        generate_authentication_options(
            rp_id=AUTHENTICATION_RP_ID,
            challenge=AUTHENTICATION_CHALLENGE,
            allow_credentials=[PublicKeyCredentialDescriptor(id=b"a-different-credential")],
            challenge_registry=registry,
        )

        with self.assertRaisesRegex(InvalidAuthenticationResponse, "allow_credentials"):
            verify_authentication(registry=registry)

        # The failed verification released its claim; the challenge is still registered
        self.assertTrue(
            registry.is_registered(
                AUTHENTICATION_CHALLENGE, AUTHENTICATION_RP_ID, ChallengeFlow.AUTHENTICATION
            )
        )

    def test_no_credential_restriction_without_allow_credentials(self) -> None:
        registry = ChallengeRegistry()
        generate_authentication_options(
            rp_id=AUTHENTICATION_RP_ID,
            challenge=AUTHENTICATION_CHALLENGE,
            challenge_registry=registry,
        )

        verify_authentication(registry=registry)

    def test_expired_challenges_are_rejected_and_cleaned_up(self) -> None:
        now = [0.0]
        registry = ChallengeRegistry(ttl=10, clock=lambda: now[0])
        generate_registration_options(
            rp_id=REGISTRATION_RP_ID,
            rp_name="Example Co",
            user_name="lee",
            user_id=REGISTRATION_USER_ID,
            challenge=REGISTRATION_CHALLENGE,
            challenge_registry=registry,
        )

        now[0] = 11.0

        with self.assertRaises(InvalidRegistrationResponse):
            verify_registration(registry=registry)

        self.assertEqual(len(registry), 0)

    def test_expired_entries_are_not_counted_against_capacity(self) -> None:
        now = [0.0]
        registry = ChallengeRegistry(ttl=10, capacity=1, clock=lambda: now[0])
        generate_authentication_options(
            rp_id=AUTHENTICATION_RP_ID,
            challenge=b"first",
            challenge_registry=registry,
        )

        now[0] = 11.0

        # Room was reclaimed from the expired entry
        generate_authentication_options(
            rp_id=AUTHENTICATION_RP_ID,
            challenge=b"second",
            challenge_registry=registry,
        )
        self.assertEqual(len(registry), 1)

    def test_rejects_issuance_at_capacity_without_evicting_live_entries(self) -> None:
        registry = ChallengeRegistry(ttl=60, capacity=1)
        generate_registration_options(
            rp_id=REGISTRATION_RP_ID,
            rp_name="Example Co",
            user_name="lee",
            user_id=REGISTRATION_USER_ID,
            challenge=REGISTRATION_CHALLENGE,
            challenge_registry=registry,
        )

        with self.assertRaises(ChallengeRegistryFull):
            generate_authentication_options(
                rp_id=AUTHENTICATION_RP_ID,
                challenge=AUTHENTICATION_CHALLENGE,
                challenge_registry=registry,
            )

        # The existing entry survived the rejected issuance
        self.assertEqual(len(registry), 1)
        verify_registration(registry=registry)

    def test_failed_verification_releases_claim_and_leaves_other_entries(self) -> None:
        registry = ChallengeRegistry()

        generate_registration_options(
            rp_id=REGISTRATION_RP_ID,
            rp_name="Example Co",
            user_name="lee",
            user_id=REGISTRATION_USER_ID,
            challenge=REGISTRATION_CHALLENGE,
            challenge_registry=registry,
        )
        generate_authentication_options(
            rp_id=AUTHENTICATION_RP_ID,
            challenge=AUTHENTICATION_CHALLENGE,
            challenge_registry=registry,
        )
        # A second registration challenge used to prove a failed verification doesn't disturb it
        generate_registration_options(
            rp_id=REGISTRATION_RP_ID,
            rp_name="Example Co",
            user_name="lee",
            user_id=b"other-user",
            challenge=b"another-registration-challenge",
            challenge_registry=registry,
        )

        # Fail a verification by presenting the right challenge with the wrong response user ID
        with self.assertRaises(InvalidRegistrationResponse):
            verify_registration(registry=registry, user_id=b"not-the-user")

        # Other entries are untouched
        self.assertTrue(
            registry.is_registered(
                AUTHENTICATION_CHALLENGE, AUTHENTICATION_RP_ID, ChallengeFlow.AUTHENTICATION
            )
        )
        self.assertTrue(
            registry.is_registered(
                b"another-registration-challenge",
                REGISTRATION_RP_ID,
                ChallengeFlow.REGISTRATION,
            )
        )

        # ...and the failed challenge itself was released, so the correct user can still use it
        verify_registration(registry=registry)

    def test_concurrent_verification_only_allows_one_success(self) -> None:
        registry = ChallengeRegistry(ttl=60)
        generate_registration_options(
            rp_id=REGISTRATION_RP_ID,
            rp_name="Example Co",
            user_name="lee",
            user_id=REGISTRATION_USER_ID,
            challenge=REGISTRATION_CHALLENGE,
            challenge_registry=registry,
        )

        successes = []
        failures = []
        ready = threading.Barrier(2)

        def attempt() -> None:
            ready.wait()
            try:
                verify_registration(registry=registry)
                successes.append(True)
            except InvalidRegistrationResponse:
                failures.append(True)

        threads = [threading.Thread(target=attempt) for _ in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

        # One succeeds; the other is rejected with the flow's normal exception. Because the
        # verifier finishes quickly it may also simply find the challenge already consumed, which
        # is still an InvalidRegistrationResponse.
        self.assertEqual(len(successes), 1)
        self.assertEqual(len(failures), 1)

    def test_stateful_behavior_without_registry_is_unchanged(self) -> None:
        # Verification without a registry still works with no bookkeeping, even for repeated checks
        verify_registration()
        verify_registration()
        verify_authentication()
        verify_authentication()

    def test_held_claim_blocks_other_verifications_until_released(self) -> None:
        registry = ChallengeRegistry()
        generate_authentication_options(
            rp_id=AUTHENTICATION_RP_ID,
            challenge=AUTHENTICATION_CHALLENGE,
            challenge_registry=registry,
        )

        claim = registry.claim(
            AUTHENTICATION_CHALLENGE,
            AUTHENTICATION_RP_ID,
            ChallengeFlow.AUTHENTICATION,
        )

        with self.assertRaisesRegex(InvalidAuthenticationResponse, "already being verified"):
            verify_authentication(registry=registry)

        # Releasing the in-flight claim makes the challenge usable again
        claim.release()
        verify_authentication(registry=registry)

    def test_claim_is_single_use_after_consume(self) -> None:
        registry = ChallengeRegistry()
        generate_authentication_options(
            rp_id=AUTHENTICATION_RP_ID,
            challenge=AUTHENTICATION_CHALLENGE,
            challenge_registry=registry,
        )

        claim = registry.claim(
            AUTHENTICATION_CHALLENGE,
            AUTHENTICATION_RP_ID,
            ChallengeFlow.AUTHENTICATION,
        )
        claim.consume()

        with self.assertRaises(InvalidAuthenticationResponse):
            verify_authentication(registry=registry)

    def test_registry_entry_points_match(self) -> None:
        # Both `flow` and the `challenge_type` alias select the same ceremony
        registry = ChallengeRegistry()
        registry.register(
            b"alias-challenge",
            "example.com",
            challenge_type=ChallengeFlow.AUTHENTICATION,
        )
        self.assertTrue(
            registry.is_registered(
                b"alias-challenge", "example.com", challenge_type="authentication"
            )
        )
        self.assertFalse(
            registry.is_registered(
                b"alias-challenge", "example.com", flow=ChallengeFlow.REGISTRATION
            )
        )

    def test_cannot_reissue_challenge_while_it_is_being_verified(self) -> None:
        registry = ChallengeRegistry()
        generate_authentication_options(
            rp_id=AUTHENTICATION_RP_ID,
            challenge=AUTHENTICATION_CHALLENGE,
            challenge_registry=registry,
        )

        claim = registry.claim(
            AUTHENTICATION_CHALLENGE,
            AUTHENTICATION_RP_ID,
            ChallengeFlow.AUTHENTICATION,
        )

        with self.assertRaises(ChallengeRegistryFull):
            generate_authentication_options(
                rp_id=AUTHENTICATION_RP_ID,
                challenge=AUTHENTICATION_CHALLENGE,
                challenge_registry=registry,
            )

        claim.release()
        # After release the re-issued challenge is a fresh entry that can be verified
        generate_authentication_options(
            rp_id=AUTHENTICATION_RP_ID,
            challenge=AUTHENTICATION_CHALLENGE,
            challenge_registry=registry,
        )
        verify_authentication(registry=registry)

    def test_optionally_disables_expiry_and_capacity(self) -> None:
        registry = ChallengeRegistry(ttl=None, capacity=None)
        for index in range(5):
            generate_authentication_options(
                rp_id=AUTHENTICATION_RP_ID,
                challenge=f"challenge-{index}".encode(),
                challenge_registry=registry,
            )
        self.assertEqual(len(registry), 5)
        self.assertTrue(
            registry.is_registered(
                b"challenge-0", AUTHENTICATION_RP_ID, ChallengeFlow.AUTHENTICATION
            )
        )
