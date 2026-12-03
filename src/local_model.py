from langchain_ollama import ChatOllama


MODEL_NAME = "gpt-oss:20b"


def create_local_model() -> ChatOllama:
    return ChatOllama(
        model=MODEL_NAME,
        temperature=0,
        num_ctx=16384,
        num_predict=4096,
        reasoning="low",
        validate_model_on_init=True,
    )