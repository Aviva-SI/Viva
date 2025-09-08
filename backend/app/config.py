from pydantic_settings import BaseSettings
from pydantic import Field


class Settings(BaseSettings):
    app_name: str = Field(default="Aviva Viva API")
    environment: str = Field(default="development")
    database_url: str = Field(default="sqlite:///./viva.db")
    cors_origins: str = Field(default="*")

    zap_api_key: str | None = None
    zap_api_addr: str = Field(default="http://localhost:8090")

    class Config:
        env_file = ".env"
        env_file_encoding = "utf-8"


settings = Settings()

