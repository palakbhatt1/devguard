from functools import lru_cache
from typing import Literal
from pydantic_settings import BaseSettings, PydanticBaseSettingsSource, SettingsConfigDict

from devguard.userconfig import KEYMAP, load_user_config


class Settings(BaseSettings):
    """Application Settings loaded from environment variables or .env file."""

    APP_ENV: str = "development"
    DEBUG: bool = True
    PORT: int = 8000

    # Database
    DATABASE_URL: str = "sqlite:///./devguard.db"

    # GitHub Webhook & API
    GITHUB_WEBHOOK_SECRET: str = ""
    GITHUB_TOKEN: str = ""

    # Alerts
    SLACK_WEBHOOK_URL: str = ""

    # LLM Settings
    LLM_PROVIDER: Literal["gemini", "openai", "ollama", "mock"] = "gemini"
    LLM_MODEL: str = "gemini-3.5-flash-lite"
    LLM_API_KEY: str = ""
    LLM_BASE_URL: str = ""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )


    @classmethod
    def settings_customise_sources(cls, settings_cls, init_settings, env_settings, dotenv_settings, file_secret_settings):
        def user_config_source() -> dict:
            return {KEYMAP[k]: v for k, v in load_user_config().items()}

        # Earlier sources win: init > env > .env > ~/.devguard/config.toml > defaults
        return (init_settings, env_settings, dotenv_settings, user_config_source, file_secret_settings)


@lru_cache()
def get_settings() -> Settings:
    """Cached settings getter."""
    return Settings()
