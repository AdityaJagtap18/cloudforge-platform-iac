"""Typed exception hierarchy for CloudForge-IaC platform services."""


class CloudForgeError(Exception):
    """Base error with safe user-facing message."""

    def __init__(self, message: str, code: str = "CLOUDFORGE_ERROR"):
        super().__init__(message)
        self.user_message = message
        self.code = code


class AuthenticationError(CloudForgeError):
    def __init__(self, message: str = "Authentication required or session expired."):
        super().__init__(message, code="AUTH_REQUIRED")


class AuthorizationError(CloudForgeError):
    def __init__(self, message: str = "Permission denied for the requested operation."):
        super().__init__(message, code="FORBIDDEN")


class ValidationError(CloudForgeError):
    def __init__(self, message: str):
        super().__init__(message, code="VALIDATION_ERROR")


class ConcurrencyLockError(CloudForgeError):
    def __init__(self, message: str):
        super().__init__(message, code="LOCK_CONFLICT")


class PreconditionError(CloudForgeError):
    def __init__(self, message: str):
        super().__init__(message, code="PRECONDITION_FAILED")


class ExternalIntegrationError(CloudForgeError):
    def __init__(self, message: str):
        super().__init__(message, code="EXTERNAL_INTEGRATION_ERROR")


class NotFoundError(CloudForgeError):
    def __init__(self, message: str):
        super().__init__(message, code="NOT_FOUND")
