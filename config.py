from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any


BASE_URL = "https://src.sjtu.edu.cn"
PROJECT_ROOT = Path(__file__).resolve().parent
DATA_DIR = PROJECT_ROOT / "data"
LOG_FILE = PROJECT_ROOT / "crawler.log"
CONFIG_FILE = PROJECT_ROOT / "config.yaml"
ENV_FILE = PROJECT_ROOT / ".env"


@dataclass(frozen=True)
class CrawlerConfig:
    cookie: str = ""
    user_agent: str = (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/124.0 Safari/537.36"
    )
    request_timeout: int = 15
    retry_times: int = 3
    retry_interval: float = 2.0
    min_delay: float = 1.0
    max_delay: float = 3.0
    crawl_post_detail: bool = True


def _strip_quotes(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
        return value[1:-1]
    return value


def _parse_scalar(value: str) -> Any:
    value = _strip_quotes(value)
    if value == "":
        return ""
    if value.lower() in {"true", "yes", "on"}:
        return True
    if value.lower() in {"false", "no", "off"}:
        return False
    try:
        if "." in value:
            return float(value)
        return int(value)
    except ValueError:
        return value


def _normalize_key(key: str) -> str:
    normalized = key.strip().lower().replace("-", "_")
    aliases = {
        "edusrc_cookie": "cookie",
        "edusrc_user_agent": "user_agent",
        "useragent": "user_agent",
        "crawl_post_detail": "crawl_post_detail",
    }
    return aliases.get(normalized, normalized)


def _load_simple_yaml(path: Path) -> dict[str, Any]:
    """Load simple top-level `key: value` YAML without adding PyYAML dependency."""
    if not path.exists():
        return {}

    values: dict[str, Any] = {}
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or ":" not in line:
            continue
        key, value = line.split(":", 1)
        key = _normalize_key(key)
        values[key] = _parse_scalar(value)
    return values


def _load_env_file(path: Path) -> dict[str, str]:
    if not path.exists():
        return {}

    values: dict[str, str] = {}
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        values[_normalize_key(key)] = _strip_quotes(value)
    return values


def _load_environment() -> dict[str, str]:
    values: dict[str, str] = {}
    for key in ("EDUSRC_COOKIE", "EDUSRC_USER_AGENT", "CRAWL_POST_DETAIL"):
        value = os.getenv(key)
        if value:
            values[_normalize_key(key)] = value
    return values


def load_config() -> CrawlerConfig:
    """
    Load crawler config.

    Precedence: defaults < config.yaml < .env < process environment.
    This keeps secrets out of config.yaml while still allowing local overrides.
    """
    merged: dict[str, Any] = {}
    merged.update(_load_simple_yaml(CONFIG_FILE))
    merged.update(_load_env_file(ENV_FILE))
    merged.update(_load_environment())

    allowed_fields = CrawlerConfig.__dataclass_fields__.keys()
    filtered = {key: value for key, value in merged.items() if key in allowed_fields}
    return CrawlerConfig(**filtered)


CONFIG = load_config()
