from __future__ import annotations

import logging
import random
import time
from typing import Any
from urllib.parse import urljoin, urlparse

import requests
from bs4 import BeautifulSoup

from config import BASE_URL, CONFIG, LOG_FILE


def setup_logger() -> logging.Logger:
    logger = logging.getLogger("edusrc_crawler")
    logger.setLevel(logging.INFO)
    logger.propagate = False

    if logger.handlers:
        return logger

    formatter = logging.Formatter(
        "%(asctime)s [%(levelname)s] %(name)s - %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    console_handler = logging.StreamHandler()
    console_handler.setFormatter(formatter)
    logger.addHandler(console_handler)

    try:
        file_handler = logging.FileHandler(LOG_FILE, encoding="utf-8")
        file_handler.setFormatter(formatter)
        logger.addHandler(file_handler)
    except OSError as exc:
        logger.warning("Failed to open log file %s, continuing with console logging only: %s", LOG_FILE, exc)

    return logger


logger = setup_logger()


class CookieExpiredError(RuntimeError):
    """Raised when EduSRC redirects to login or returns a login-required page."""


def build_url(url: str) -> str:
    return urljoin(BASE_URL, url)


def build_headers(extra_headers: dict[str, str] | None = None) -> dict[str, str]:
    headers = {
        "User-Agent": CONFIG.user_agent,
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8",
        "Connection": "keep-alive",
    }
    if CONFIG.cookie:
        headers["Cookie"] = CONFIG.cookie
    if extra_headers:
        headers.update(extra_headers)
    return headers


def _is_login_url(url: str) -> bool:
    path = urlparse(url).path.rstrip("/")
    return path == "/login"


def _response_requires_login(response: requests.Response) -> bool:
    if _is_login_url(response.url):
        return True

    for history_response in response.history:
        location = history_response.headers.get("Location", "")
        if _is_login_url(urljoin(history_response.url, location)):
            return True

    text = response.text
    login_markers = (
        "\u8bf7\u5148\u767b\u5f55",
        "\u8bf7\u767b\u5f55",
        "\u767b\u5f55\u540e\u8bbf\u95ee",
    )
    return any(marker in text for marker in login_markers)


def safe_request(url: str, **kwargs: Any) -> BeautifulSoup | None:
    """
    Request a page with shared headers, retries, and anti-rate-limit delay.

    All crawler modules should call this function for network requests.
    It returns a BeautifulSoup object on success and None after repeated failure.
    """
    delay = random.uniform(CONFIG.min_delay, CONFIG.max_delay)
    time.sleep(delay)

    request_url = build_url(url)
    headers = build_headers(kwargs.pop("headers", None))
    timeout = kwargs.pop("timeout", CONFIG.request_timeout)

    for attempt in range(1, CONFIG.retry_times + 1):
        try:
            response = requests.get(
                request_url,
                headers=headers,
                timeout=timeout,
                **kwargs,
            )
            response.raise_for_status()
            if _response_requires_login(response):
                message = (
                    "EduSRC cookie may be expired or invalid. "
                    "Please update EDUSRC_COOKIE in .env and retry."
                )
                logger.error("%s url=%s final_url=%s", message, request_url, response.url)
                raise CookieExpiredError(message)
            response.encoding = response.apparent_encoding or response.encoding
            return BeautifulSoup(response.text, "lxml")
        except CookieExpiredError:
            raise
        except requests.RequestException as exc:
            logger.warning(
                "Request failed: url=%s attempt=%s/%s error=%s",
                request_url,
                attempt,
                CONFIG.retry_times,
                exc,
            )
            if attempt < CONFIG.retry_times:
                time.sleep(CONFIG.retry_interval)
        except Exception as exc:
            logger.exception("Unexpected error when requesting %s: %s", request_url, exc)
            return None

    logger.error("Request exhausted retries: url=%s", request_url)
    return None
