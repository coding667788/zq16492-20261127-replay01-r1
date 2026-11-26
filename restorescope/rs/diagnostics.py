from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Diagnostic:
    """清单/策略加载与评估过程中发现的一条问题。"""

    source: str
    code: str
    message: str
    ref: str = ""

    def to_dict(self) -> dict:
        return {
            "source": self.source,
            "code": self.code,
            "message": self.message,
            "ref": self.ref,
        }
