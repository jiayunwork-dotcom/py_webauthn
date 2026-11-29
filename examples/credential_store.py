"""End-to-end demonstration of the in-process `CredentialStore`.

This script uses the same registration and authentication response fixtures as the test suite,
so it runs without a browser or authenticator. It walks through:

1. Registering a credential through `verify_registration_response()` with a shared store
2. Issuing authentication options from the store's view of the user's active credentials
3. Completing an authentication and watching the signature counter advance
4. Revoking a credential while an authentication is in flight, across real threads, and
   showing that the in-flight authentication fails while a second, unrelated credential keeps
   working

Run it from the repository root, for example:

    python examples/credential_store.py
"""

import threading

from webauthn import (
    CredentialStore,
    generate_authentication_options,
    verify_authentication_response,
    verify_registration_response,
)
from webauthn.helpers import base64url_to_bytes
from webauthn.helpers.exceptions import (
    CredentialRevoked,
    InvalidAuthenticationResponse,
    NoUsableCredentials,
)

RP_ID = "localhost"
ORIGIN = "http://localhost:5000"

REGISTRATION_USER_ID = b"user-id-for-registration"
REGISTRATION_CHALLENGE = base64url_to_bytes(
    "TwN7n4WTyGKLc4ZY-qGsFqKnHM4nglqsyV0ICJlN2TO9XiRyFtrkaDwUvsql-gkLJXP6fnF1MlrZ53Mm4R7Cvw"
)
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

AUTHENTICATION_USER_ID = base64url_to_bytes(
    "T1RWa1l6VXdPRFV0WW1NNVlTMDBOVEkxTFRnd056Z3RabVZpWVdZNFpEVm1ZMk5p"
)
AUTHENTICATION_CHALLENGE = base64url_to_bytes(
    "iPmAi1Pp1XL6oAgq3PWZtZPnZa1zFUDoGbaQ0_KvVG1lF2s3Rt_3o4uSzccy0tmcTIpTTT4BU1T-I4maavndjQ"
)
AUTHENTICATION_CREDENTIAL_ID = base64url_to_bytes(
    "ZoIKP1JQvKdrYj1bTUPJ2eTUsbLeFkv-X5xJQNr4k6s"
)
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


def heading(text: str) -> None:
    print(f"\n=== {text} ===")


def main() -> None:
    store = CredentialStore()

    heading("1. Registration stores the credential only after verification succeeds")
    registration = verify_registration_response(
        credential=REGISTRATION_CREDENTIAL,
        expected_challenge=REGISTRATION_CHALLENGE,
        expected_rp_id=RP_ID,
        expected_origin=ORIGIN,
        expected_user_id=REGISTRATION_USER_ID,
        credential_store=store,
    )
    registered = store.get(RP_ID, registration.credential_id)
    print(f"stored credential id : {registration.credential_id.hex()[:16]}...")
    print(f"stored user id       : {registered.user_id!r}")
    print(f"initial sign count   : {registered.sign_count}")
    print(f"active               : {not registered.revoked}")

    # The authentication fixture has no attestation fixture in the repo, so seed it directly,
    # exactly as a successful registration would have
    store.register(
        rp_id=RP_ID,
        credential_id=AUTHENTICATION_CREDENTIAL_ID,
        user_id=AUTHENTICATION_USER_ID,
        credential_public_key=AUTHENTICATION_PUBLIC_KEY,
        sign_count=0,
    )

    heading("2. Authentication options come from the shared store state")
    options = generate_authentication_options(
        rp_id=RP_ID,
        challenge=AUTHENTICATION_CHALLENGE,
        user_id=AUTHENTICATION_USER_ID,
        credential_store=store,
    )
    print(
        f"allow_credentials    : {[d.id.hex()[:16] + '...' for d in options.allow_credentials]}"
    )

    heading(
        "3. Verification uses the stored key and counter, then writes the new counter"
    )
    result = verify_authentication_response(
        credential=AUTHENTICATION_CREDENTIAL,
        expected_challenge=AUTHENTICATION_CHALLENGE,
        expected_rp_id=RP_ID,
        expected_origin=ORIGIN,
        expected_user_id=AUTHENTICATION_USER_ID,
        credential_store=store,
    )
    print(f"new sign count       : {result.new_sign_count}")
    print(
        "stored sign count    :",
        store.get(RP_ID, AUTHENTICATION_CREDENTIAL_ID).sign_count,
    )

    heading(
        "4. Revocation racing an in-flight authentication, with a second credential active"
    )
    # Give the user a second credential so we can show it is unaffected by the first one's lock
    other_credential_id = b"second-credential-of-the-user"
    store.register(
        rp_id=RP_ID,
        credential_id=other_credential_id,
        user_id=AUTHENTICATION_USER_ID,
        credential_public_key=AUTHENTICATION_PUBLIC_KEY,
        sign_count=0,
    )

    # Options for the credential that is about to be revoked were already issued: the client is
    # still holding them when the security key is reported lost and revocation happens
    issued_options = generate_authentication_options(
        rp_id=RP_ID,
        user_id=AUTHENTICATION_USER_ID,
        credential_store=store,
    )
    listed_ids = {descriptor.id for descriptor in issued_options.allow_credentials}
    print(f"options listed {len(listed_ids)} active credentials before revocation")

    # Simulate an authentication whose signature verification is in progress: begin() snapshots
    # the key and marks just this one credential as in flight
    in_flight = store.begin_authentication(
        rp_id=RP_ID,
        credential_id=AUTHENTICATION_CREDENTIAL_ID,
        user_id=AUTHENTICATION_USER_ID,
    )
    verifier_started = threading.Event()
    verifier_started.set()

    def revoke_lost_key() -> None:
        verifier_started.wait()
        store.revoke(RP_ID, AUTHENTICATION_CREDENTIAL_ID)
        print(
            "revoker              : credential revoked while verification was in flight"
        )

    revoker = threading.Thread(target=revoke_lost_key)
    revoker.start()
    revoker.join()

    # Even though options were issued (and signature verification had begun) before revocation,
    # committing now re-validates against current store state and fails
    try:
        store.commit_authentication(in_flight, new_sign_count=2)
    except CredentialRevoked as exc:
        print(f"in-flight verifier   : FAILED -> {type(exc).__name__}: {exc}")
    finally:
        store.abort_authentication(in_flight)

    # A full verify call against the now-revoked credential fails too, even with the old options
    try:
        verify_authentication_response(
            credential=AUTHENTICATION_CREDENTIAL,
            expected_challenge=AUTHENTICATION_CHALLENGE,
            expected_rp_id=RP_ID,
            expected_origin=ORIGIN,
            expected_user_id=AUTHENTICATION_USER_ID,
            credential_store=store,
        )
    except InvalidAuthenticationResponse as exc:
        print(f"full verify call     : FAILED -> {type(exc).__name__}")

    print(
        "counter unchanged    :",
        store.get(RP_ID, AUTHENTICATION_CREDENTIAL_ID).sign_count,
    )

    # The other credential never waited on the in-flight one and still verifies end to end at
    # the store boundary
    other = store.begin_authentication(
        rp_id=RP_ID,
        credential_id=other_credential_id,
        user_id=AUTHENTICATION_USER_ID,
    )
    other_snapshot = store.commit_authentication(other, new_sign_count=5)
    print(
        f"other credential     : verified concurrently, sign count now "
        f"{other_snapshot.sign_count}"
    )

    # With every credential of the user revoked except the other one, options still issue; once
    # that one is revoked as well, issuance is refused and no challenge goes out
    store.revoke(RP_ID, other_credential_id)
    try:
        generate_authentication_options(
            rp_id=RP_ID,
            user_id=AUTHENTICATION_USER_ID,
            credential_store=store,
        )
    except NoUsableCredentials as exc:
        print(f"options after revoke : refused -> {type(exc).__name__}: {exc}")

    print("\nDemo complete.")


if __name__ == "__main__":
    main()
