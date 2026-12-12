from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator


class Event(BaseModel):
    """Milliseconds since Unix epoch. Policy context comes from trusted enrichment."""

    model_config = ConfigDict(extra="forbid", allow_inf_nan=False)
    event_id: str = Field(min_length=1, pattern=r"^[^,\r\n]+$")
    event_time: int = Field(ge=0)
    ingest_time: int = Field(ge=0)
    actor: str = Field(min_length=1)
    role_arn: str = Field(min_length=1)
    session_id: str | None = None
    sensor: Literal["cloudtrail", "decoy", "gateway"] = "cloudtrail"
    service: str
    api: str
    source_ip: str = ""
    user_agent: str = ""
    subject_name: str = ""
    arg_hash: str = ""
    denied: int = Field(default=0, ge=0, le=1)
    stage: Literal["discovery", "identity", "enumeration", "write", "other"] = "other"
    network: str = ""
    model_id: str = ""
    bulk: int = Field(default=0, ge=0, le=1)
    sensitive: int = Field(default=0, ge=0, le=1)
    canary: int = Field(default=0, ge=0, le=1)
    warm: int = Field(default=0, ge=0, le=1)
    novel: int = Field(default=0, ge=0, le=1)
    new_network: int = Field(default=0, ge=0, le=1)
    new_model: int = Field(default=0, ge=0, le=1)
    paced_role: int = Field(default=0, ge=0, le=1)
    change_window: int = Field(default=0, ge=0, le=1)

    @model_validator(mode="after")
    def validate_clock(self):
        if self.ingest_time < self.event_time:
            raise ValueError("ingestion precedes event")
        return self
