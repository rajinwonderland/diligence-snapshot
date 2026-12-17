"""Scanner interface shared by all diligence scanners."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field

from diligence_snapshot.config import ScanConfig
from diligence_snapshot.models import Finding


@dataclass(slots=True)
class ScanResult:
    name: str
    findings: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    metrics: dict[str, object] = field(default_factory=dict)


class Scanner(ABC):
    name: str

    @abstractmethod
    def scan(self, config: ScanConfig) -> ScanResult:
        raise NotImplementedError
