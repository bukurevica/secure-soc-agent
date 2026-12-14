from langchain_ollama import ChatOllama
from pydantic import ValidationError
from src.investigation_errors import InvestigationError

import httpx

MODEL_NAME = "gpt-oss:20b"
MODEL_CONNECT_TIMEOUT = 10.0
MODEL_READ_TIMEOUT = 120.0

def create_local_model() -> ChatOllama:
    """Initialize the local model with controlled failure handling."""

    try:
        return ChatOllama(
            model=MODEL_NAME,
            temperature=0,
            num_ctx=16384,
            num_predict=4096,
            reasoning="low",
            validate_model_on_init=True,
            client_kwargs={
                "timeout": httpx.Timeout(
                    connect=MODEL_CONNECT_TIMEOUT,
                    read=MODEL_READ_TIMEOUT,
                    write=30.0,
                    pool=10.0,
                )
            },
        )

    except httpx.TimeoutException as error:
        raise InvestigationError(
            "MODEL_TIMEOUT",
            "The local model timed out during initialization.",
        ) from error

    except ConnectionError as error:
        raise InvestigationError(
            "MODEL_UNAVAILABLE",
            "The local investigation model is unavailable.",
        ) from error
    
    except ValidationError as error:
        errors = error.errors()

        if (
            len(errors) == 1
            and errors[0]["type"] == "value_error"
            and "not found in Ollama" in errors[0]["msg"]
        ):
            raise InvestigationError(
                "MODEL_NOT_FOUND",
                "The configured investigation model is not installed.",
            ) from error

        raise