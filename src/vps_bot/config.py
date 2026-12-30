from pathlib import Path
from zoneinfo import ZoneInfo

from pydantic import BaseModel, Field, HttpUrl, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Config(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore", hide_input_in_errors=True)
    bot_token: SecretStr
    owner_id: int = Field(gt=0)
    panel_url: HttpUrl
    panel_token: SecretStr
    subscription_base: HttpUrl
    data_dir: Path = Path("data")
    backup_config: Path | None = None
    diag_url: str = ""
    deepseek_api_key: SecretStr | None = None
    deepseek_model: str = "deepseek-chat"

    @field_validator("panel_url", "subscription_base")
    @classmethod
    def https(cls, v):
        if v.scheme != "https" or v.username or v.password or v.query or v.fragment:
            raise ValueError("Требуется HTTPS URL без параметров")
        return v


class Settings(BaseModel):
    inbounds: list[int] = []
    sally_profiles: list[int] = []
    sally_auto_json: bool = False
    gb: int = Field(0, ge=0, le=100000)
    days: int = Field(0, ge=0, le=36500)
    ips: int = Field(0, ge=0, le=1000)
    poll_seconds: int = Field(60, ge=15, le=3600)
    attempts: int = Field(3, ge=1, le=10)
    backup_time: str = Field(
        "sun 04:00", pattern=r"^(mon|tue|wed|thu|fri|sat|sun) ([01]\d|2[0-3]):[0-5]\d$"
    )
    timezone: str = "Europe/Moscow"
    reminder_day: int = Field(1, ge=1, le=28)
    support: str = Field("", pattern=r"^([a-zA-Z0-9_]{5,32})?$")
    cpu: int = Field(90, ge=1, le=100)
    ram: int = Field(90, ge=1, le=100)
    disk: int = Field(85, ge=1, le=100)
    language: str = Field("ru", pattern="^(ru|en)$")

    @field_validator("timezone")
    @classmethod
    def valid_zone(cls, v):
        try:
            ZoneInfo(v)
        except (ValueError, KeyError) as e:
            raise ValueError("IANA timezone") from e
        return v
