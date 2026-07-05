from __future__ import annotations


class CryptoError(Exception):
    """Base class for crypto failures."""


class CryptoProviderUnavailableError(CryptoError):
    """Raised when the requested crypto backend is unavailable."""


class SignatureVerificationError(CryptoError):
    """Raised when an identity signature does not verify."""


class UnsupportedAlgorithmError(CryptoError):
    """Raised when a peer proposes an unsupported algorithm."""


class DecryptionError(CryptoError):
    """Raised when authenticated decryption fails."""
