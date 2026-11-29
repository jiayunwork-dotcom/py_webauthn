class WebAuthnException(Exception):
    pass


class InvalidRegistrationOptions(WebAuthnException):
    pass


class InvalidRegistrationResponse(WebAuthnException):
    pass


class InvalidAuthenticationOptions(WebAuthnException):
    pass


class InvalidAuthenticationResponse(WebAuthnException):
    pass


class InvalidPublicKeyStructure(WebAuthnException):
    pass


class UnsupportedPublicKeyType(WebAuthnException):
    pass


class InvalidJSONStructure(WebAuthnException):
    pass


class InvalidAuthenticatorDataStructure(WebAuthnException):
    pass


class SignatureVerificationException(WebAuthnException):
    pass


class UnsupportedAlgorithm(WebAuthnException):
    pass


class UnsupportedPublicKey(WebAuthnException):
    pass


class UnsupportedEC2Curve(WebAuthnException):
    pass


class InvalidTPMPubAreaStructure(WebAuthnException):
    pass


class InvalidTPMCertInfoStructure(WebAuthnException):
    pass


class InvalidCertificateChain(WebAuthnException):
    pass


class InvalidBackupFlags(WebAuthnException):
    pass


class InvalidCBORData(WebAuthnException):
    pass


class InvalidAttestationObjectStructure(WebAuthnException):
    pass


class ChallengeRegistryFull(
    InvalidRegistrationOptions,
    InvalidAuthenticationOptions,
    ValueError,
):
    """Raised when a `ChallengeRegistry` has no room for another unexpired challenge.

    This inherits from the options exceptions for both ceremonies, so the exact same exception
    type is raised whether registration or authentication options are being issued, and from
    `ValueError` so callers that treat a full registry as a bad argument continue to work.
    """

    pass


class CredentialStoreError(WebAuthnException):
    """Base class for errors raised by the in-process credential store.

    Subclasses also inherit from the verification or options exception of the ceremony during
    which they are raised, so callers that only catch `InvalidRegistrationResponse`,
    `InvalidAuthenticationResponse`, or `InvalidAuthenticationOptions` keep working.
    """

    pass


class CredentialAlreadyRegistered(
    CredentialStoreError,
    InvalidRegistrationResponse,
    ValueError,
):
    """Raised when an (rp_id, credential ID) pair is registered a second time.

    The pair can only ever be registered once, including when the credential it identifies has
    since been revoked.
    """

    pass


class CredentialNotFound(
    CredentialStoreError,
    InvalidAuthenticationResponse,
    KeyError,
):
    """Raised when a required credential is absent from the store.

    This covers credentials that were never registered as well as credentials that have been
    revoked: a revoked entry remains in the store but is no longer active.
    """

    pass


class CredentialRevoked(
    CredentialStoreError,
    InvalidAuthenticationResponse,
):
    """Raised when verification attempts to use a credential that has been revoked.

    Revocation takes effect immediately, even when authentication options were issued or
    signature verification had already started before the credential was revoked.
    """

    pass


class CredentialInUse(
    CredentialStoreError,
    InvalidAuthenticationResponse,
):
    """Raised when a credential is already being verified by another in-flight ceremony.

    A credential can only be used to complete one authentication at a time. Other credentials
    are not affected and may still be verified concurrently.
    """

    pass


class SignCountReplay(
    CredentialStoreError,
    InvalidAuthenticationResponse,
):
    """Raised when a response's sign count does not advance beyond the stored count.

    A zero response count against a zero stored count is accepted (an authenticator that does
    not implement a signature counter). In every other case the response count must be strictly
    greater than the count stored when this authentication became active.
    """

    pass


class NoUsableCredentials(
    CredentialStoreError,
    InvalidAuthenticationOptions,
    ValueError,
):
    """Raised when authentication options cannot list any usable credential.

    Either the user has no active credential for the RP, or an explicit allow list filtered
    every active credential out. No challenge is issued in this case.
    """

    pass
