from datetime import date
from ipaddress import IPv4Network, ip_network
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


class PortRange(BaseModel):
    model_config = ConfigDict(extra="forbid")

    start: int = Field(ge=1, le=65535)
    end: int = Field(ge=1, le=65535)

    @model_validator(mode="before")
    @classmethod
    def parse(cls, value):
        """Accept 443, "443" or "8000-8010" and turn it into {"start": ..., "end": ...}."""
        if isinstance(value, dict):
            return value
        if isinstance(value, int):
            return {"start": value, "end": value}
        if isinstance(value, str):
            if "-" in value:
                start, end = value.split("-")
                return {"start": int(start), "end": int(end)}
            return {"start": int(value), "end": int(value)}
        raise ValueError(f"invalid port: {value!r}")

    @model_validator(mode="after")
    def check_order(self):
        """Reject ranges where start > end."""
        if self.start > self.end:
            raise ValueError(f" The value is incorrect : {self.start, self.end!r}")
        return self

    @property
    def size(self) -> int:
        return self.end - self.start + 1

    def to_iptables(self) -> str:
        if self.start == self.end:
            return str(self.start)
        return f"{self.start}:{self.end}"


class FirewallRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(pattern=r"^REQ-\d{4}$")
    team: str
    description: str
    source: IPv4Network
    destination: IPv4Network
    protocol: Literal["tcp", "udp"]
    ports: list[PortRange] = Field(min_length=1)
    created: date
    expires: date
    justification: str

    @field_validator("source", "destination", mode="before")
    @classmethod
    def reject_host_bits(cls, value):
        """Refuse "10.10.0.5/24" and suggest "10.10.0.0/24"."""
        try:
            return ip_network(value, strict=True)
        except ValueError:
            suggestion = ip_network(value, strict=False)
            raise ValueError(f"host bits set in {value}; did you mean {suggestion}?") from None
