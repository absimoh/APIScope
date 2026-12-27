"""Typed result models used by APIScope."""

from dataclasses import asdict, dataclass


@dataclass(frozen=True)
class Finding:
    rule_id: str
    title: str
    severity: str
    location: str
    detail: str
    recommendation: str

    def as_dict(self) -> dict[str, str]:
        return asdict(self)
