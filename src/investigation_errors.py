class InvestigationError(Exception):
    """Base exception for controlled investigation failures."""

    def __init__(self, code: str, message: str):
        self.code = code
        self.message = message
        super().__init__(message)

    def to_dict(self) -> dict[str, str]:
        """Return a structured investigation failure."""

        return {
            "status": "INVESTIGATION_FAILED",
            "error_code": self.code,
            "message": self.message,
        }

