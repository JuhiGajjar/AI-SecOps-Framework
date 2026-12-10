"""
Settings for the archived (optional) LLM provider.

Not used by the v1.1 decision engine. Only ``legacy.llm.groq_provider`` reads
these values; install ``requirements/legacy.txt`` to use it.
"""

from pydantic_settings import BaseSettings, SettingsConfigDict


class LegacyLLMSettings(BaseSettings):
    GROQ_API_KEY: str = ""
    MODEL_NAME: str = "llama-3.3-70b-versatile"
    TEMPERATURE: float = 0.2
    MAX_TOKENS: int = 2048

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")


settings = LegacyLLMSettings()
