"""Validated configuration for a single-cluster, multi-workload Watcher."""
import json
import math
import os
import re
from dataclasses import dataclass
from pathlib import Path

DNS_LABEL = re.compile(r"[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?")


@dataclass(frozen=True)
class Target:
    namespace: str
    service: str

    def __post_init__(self):
        for value in (self.namespace, self.service):
            if not isinstance(value, str) or not DNS_LABEL.fullmatch(value):
                raise ValueError("Target namespace and service must be DNS labels.")


@dataclass(frozen=True)
class Settings:
    targets: tuple[Target, ...]
    out_dir: Path
    interval: float = 10
    cooldown: float = 300
    min_errors: float = 5
    error_ratio: float = 0.10
    db_path: Path | None = None

    def __post_init__(self):
        if not self.targets or len(set(self.targets)) != len(self.targets):
            raise ValueError("Configure at least one target; duplicate targets are not allowed.")
        for name in ("interval", "cooldown", "min_errors", "error_ratio"):
            value = getattr(self, name)
            if not math.isfinite(value) or value <= 0:
                raise ValueError(f"{name} must be finite and positive.")
        if self.error_ratio > 1:
            raise ValueError("error_ratio must be a fraction between 0 and 1.")

    @classmethod
    def from_env(cls, env=None):
        env = os.environ if env is None else env
        raw = env.get("WATCH_TARGETS")
        if raw is None:
            targets = (Target(env.get("NAMESPACE", "default"), env.get("SERVICE", "demo-api")),)
        else:
            values = json.loads(raw)
            if not isinstance(values, list) or any(
                not isinstance(item, dict) or set(item) != {"namespace", "service"}
                for item in values
            ):
                raise ValueError("WATCH_TARGETS must be a JSON array of namespace/service objects.")
            targets = tuple(Target(**item) for item in values)
        return cls(
            targets=targets,
            out_dir=Path(env.get("INCIDENT_DIR", str(Path.home() / "autotops" / "incidents"))),
            interval=float(env.get("INTERVAL", "10")),
            cooldown=float(env.get("COOLDOWN", "300")),
            min_errors=float(env.get("ERRORS_5XX_MIN_COUNT", "5")),
            error_ratio=float(env.get("ERRORS_5XX_RATIO", "0.10")),
            db_path=Path(env["AUTOTOPS_DB_PATH"]) if "AUTOTOPS_DB_PATH" in env else None,
        )
