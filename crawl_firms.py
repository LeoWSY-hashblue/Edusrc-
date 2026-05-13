from __future__ import annotations

import argparse
import re
from typing import Any

import pandas as pd
from bs4 import BeautifulSoup, Tag

from config import DATA_DIR
from utils import CookieExpiredError, build_url, logger, safe_request


LIST_URL_TEMPLATE = "/rank/company/?page={page}"
DEFAULT_START_PAGE = 1
DEFAULT_END_PAGE = 17
OUTPUT_FILE = DATA_DIR / "firms.csv"


HEADER_ALIASES = {
    "#": "rank",
    "\u5f00\u53d1\u5546": "firm_name",
    "\u5382\u5546": "firm_name",
    "\u4fee\u590d\u7387": "fix_rate",
    "\u6f0f\u6d1e\u6570": "vulnerability_count",
    "\u6f0f\u6d1e\u6570\u91cf": "vulnerability_count",
    "\u79ef\u5206": "points",
}


def clean_text(value: str) -> str:
    return " ".join(value.split())


def parse_firm_id(href: str) -> str:
    match = re.search(r"/list/company/(\d+)/?", href)
    return match.group(1) if match else ""


def normalize_header(header: str, index: int) -> str:
    header = clean_text(header)
    if header in HEADER_ALIASES:
        return HEADER_ALIASES[header]
    return f"extra_{index}_{header}" if header else f"extra_{index}"


def extract_headers(table: Tag) -> list[str]:
    # Selector based on current EduSRC company ranking table structure:
    # first <tr> in table.minos-list is the header row.
    header_row = table.select_one("tr")
    if not header_row:
        return []
    return [
        normalize_header(cell.get_text(" ", strip=True), index)
        for index, cell in enumerate(header_row.find_all(["td", "th"]), start=1)
    ]


def parse_company_row(row: Tag, headers: list[str]) -> dict[str, Any] | None:
    cells = row.find_all(["td", "th"])
    if len(cells) < 2:
        return None

    # Selector based on current EduSRC company ranking links:
    # company detail/list links look like /list/company/<company_id>.
    link = row.select_one('a[href*="/list/company/"]')
    if not link:
        return None

    href = link.get("href", "")
    firm_id = parse_firm_id(href)
    firm_name = clean_text(link.get_text(" ", strip=True))
    if not firm_id or not firm_name:
        return None

    data: dict[str, Any] = {
        "firm_id": firm_id,
        "firm_name": firm_name,
        "firm_url": build_url(href),
    }

    for index, cell in enumerate(cells):
        key = headers[index] if index < len(headers) else f"extra_{index + 1}"
        value = clean_text(cell.get_text(" ", strip=True))
        if key == "firm_name":
            continue
        data[key] = value

    return data


def parse_firms_from_page(soup: BeautifulSoup, page: int) -> list[dict[str, Any]]:
    # Selector based on current EduSRC company ranking page structure:
    # the ranking data is stored in table.minos-list.
    table = soup.select_one("table.minos-list")
    if not table:
        logger.warning("No company ranking table found on page %s", page)
        return []

    headers = extract_headers(table)
    firms: list[dict[str, Any]] = []

    # Selector based on current page structure: skip header row and parse data rows.
    for row in table.select("tr")[1:]:
        try:
            firm = parse_company_row(row, headers)
            if firm:
                firm["source_page"] = page
                firms.append(firm)
        except CookieExpiredError:
            raise
        except Exception as exc:
            logger.exception("Failed to parse company row on page %s: %s", page, exc)

    return firms


def crawl_firms(start_page: int = DEFAULT_START_PAGE, end_page: int = DEFAULT_END_PAGE) -> list[dict[str, Any]]:
    all_firms: list[dict[str, Any]] = []
    seen_ids: set[str] = set()

    for page in range(start_page, end_page + 1):
        url = LIST_URL_TEMPLATE.format(page=page)
        logger.info("Crawling company ranking page %s: %s", page, build_url(url))
        soup = safe_request(url)
        if soup is None:
            logger.error("Skip page %s because request failed", page)
            continue

        firms = parse_firms_from_page(soup, page)
        logger.info("Parsed %s companies from page %s", len(firms), page)

        for firm in firms:
            firm_id = str(firm["firm_id"])
            if firm_id in seen_ids:
                logger.warning("Duplicate firm_id skipped: %s", firm_id)
                continue
            seen_ids.add(firm_id)
            all_firms.append(firm)

    return all_firms


def save_firms(firms: list[dict[str, Any]]) -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)

    columns = [
        "firm_id",
        "firm_name",
        "firm_url",
        "rank",
        "fix_rate",
        "vulnerability_count",
        "points",
        "source_page",
    ]
    dynamic_columns = sorted({key for firm in firms for key in firm.keys()} - set(columns))
    df = pd.DataFrame(firms)
    df = df.reindex(columns=[column for column in columns if column in df.columns] + dynamic_columns)
    df.to_csv(OUTPUT_FILE, index=False, encoding="utf-8-sig")
    logger.info("Saved %s companies to %s", len(df), OUTPUT_FILE)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Crawl EduSRC company ranking pages.")
    parser.add_argument(
        "--limit",
        type=int,
        default=None,
        help="Limit how many ranking pages to crawl from page 1, for example --limit 1.",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    end_page = DEFAULT_END_PAGE
    if args.limit is not None:
        if args.limit < 1:
            raise ValueError("--limit must be greater than or equal to 1")
        end_page = min(DEFAULT_END_PAGE, DEFAULT_START_PAGE + args.limit - 1)
        logger.info("Limit enabled: crawling first %s ranking page(s)", args.limit)

    firms = crawl_firms(end_page=end_page)
    save_firms(firms)


if __name__ == "__main__":
    main()
