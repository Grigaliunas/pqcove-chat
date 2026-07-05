from __future__ import annotations


class ProtocolError(Exception):
    """Base class for protocol failures."""


class FrameTooLargeError(ProtocolError):
    """Raised when a frame exceeds the configured size limit."""


class InvalidMessageTypeError(ProtocolError):
    """Raised when a frame type is unknown or missing."""


class HandshakeFailedError(ProtocolError):
    """Raised when a peer handshake fails."""


class UnsupportedAlgorithmError(ProtocolError):
    """Raised when a peer proposes an unsupported algorithm."""


class SessionNotFoundError(ProtocolError):
    """Raised when a message references an unknown session."""


class ReplayDetectedError(ProtocolError):
    """Raised when a message counter is reused or decreases."""


class PeerBlockedError(ProtocolError):
    """Raised when a peer is blocked due to policy or identity change."""


class ValidationError(ProtocolError):
    """Raised when message validation fails."""
