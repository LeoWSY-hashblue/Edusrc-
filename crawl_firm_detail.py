from __future__ import annotations

import argparse
import re
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

import pandas as pd
from bs4 import BeautifulSoup, Tag

from config import DATA_DIR
from utils import CookieExpiredError, logger, safe_request


FIRMS_FILE = DATA_DIR / "firms.csv"
DETAILS_FILE = DATA_DIR / "firm_details.csv"
VULNERABILITIES_FILE = DATA_DIR / "vulnerabilities.csv"


VULNERABILITY_COLUMNS = [
    "vuln_id",
    "title",
    "school_name",
    "submit_time",
    "affected_org",
    "affected_org_id",
    "developer",
    "developer_id",
    "author",
    "author_id",
    "level",
    "rank_score",
    "is_public",
    "review_comment",
    "vuln_type",
    "source_firm_id",
]

DETAIL_COLUMNS = [
    "firm_id",
    "firm_name",
    "firm_url",
    "official_url",
    "description",
    "total_count",
    "fix_rate",
    "level_distribution",
    "type_distribution",
    "crawled_pages",
]

VULN_TYPE_RULES = [
    ("\u0043\u0056\u0045", "CVE"),
    ("\u0053\u0051\u004c\u6ce8\u5165", "\u0053\u0051\u004c\u6ce8\u5165"),
    ("\u6ce8\u5165", "\u6ce8\u5165"),
    ("\u0058\u0053\u0053", "XSS"),
    ("\u8de8\u7ad9", "XSS"),
    ("\u6587\u4ef6\u4e0a\u4f20", "\u6587\u4ef6\u4e0a\u4f20"),
    ("\u4efb\u610f\u6587\u4ef6", "\u6587\u4ef6\u8bfb\u5199"),
    ("\u76ee\u5f55\u904d\u5386", "\u76ee\u5f55\u904d\u5386"),
    ("\u654f\u611f\u4fe1\u606f", "\u654f\u611f\u4fe1\u606f\u6cc4\u9732"),
    ("\u4fe1\u606f\u6cc4\u9732", "\u654f\u611f\u4fe1\u606f\u6cc4\u9732"),
    ("\u672a\u6388\u6743", "\u672a\u6388\u6743\u8bbf\u95ee"),
    ("\u8d8a\u6743", "\u8d8a\u6743"),
    ("\u5f31\u53e3\u4ee4", "\u5f31\u53e3\u4ee4"),
    ("\u903b\u8f91", "\u903b\u8f91\u7f3a\u9677"),
    ("\u547d\u4ee4\u6267\u884c", "\u547d\u4ee4\u6267\u884c"),
    ("\u8fdc\u7a0b\u4ee3\u7801\u6267\u884c", "\u8fdc\u7a0b\u4ee3\u7801\u6267\u884c"),
    ("\u4ee3\u7801\u6267\u884c", "\u4ee3\u7801\u6267\u884c"),
]

SCHOOL_NAME_PATTERN = re.compile(
    r"([\u4e00-\u9fa5A-Za-z0-9()（）·]+?(?:\u804c\u4e1a\u6280\u672f\u5b66\u9662|\u9ad8\u7b49\u4e13\u79d1\u5b66\u6821|\u804c\u4e1a\u5b66\u9662|\u804c\u4e1a\u5927\u5b66|\u5927\u5b66|\u5b66\u9662|\u9644\u5c5e\u4e2d\u5b66|\u9644\u4e2d|\u4e2d\u5b66|\u5c0f\u5b66|\u5e7c\u513f\u56ed|\u5b66\u6821))"
)


def clean_text(value: str) -> str:
    return " ".join(value.split())


def extract_id(href: str, pattern: str) -> str:
    match = re.search(pattern, href)
    return match.group(1) if match else ""


def extract_vuln_id(href: str) -> str:
    return extract_id(href, r"/post/(\d+)/?")


def extract_author_id(href: str) -> str:
    return extract_id(href, r"/profile/(\d+)/?")


def infer_vuln_type(title: str) -> str:
    normalized = title.lower()
    for keyword, vuln_type in VULN_TYPE_RULES:
        if keyword.lower() in normalized:
            return vuln_type
    return ""


def infer_school_name(title: str) -> str:
    normalized = clean_text(title)
    if not normalized:
        return ""

    match = SCHOOL_NAME_PATTERN.search(normalized)
    if match:
        return clean_text(match.group(1))

    segments = re.split(r"[-_/\\|,:：，*()\[\]（）【】\s]+", normalized)
    for segment in segments:
        if not segment:
            continue
        match = SCHOOL_NAME_PATTERN.search(segment)
        if match:
            return clean_text(match.group(1))
    return ""


def append_page_param(url: str, page: int) -> str:
    separator = "&" if "?" in url else "?"
    return f"{url}{separator}page={page}"


def load_existing_firm_ids() -> set[str]:
    if not DETAILS_FILE.exists():
        return set()
    try:
        df = pd.read_csv(DETAILS_FILE, dtype={"firm_id": str})
    except Exception as exc:
        logger.warning("Failed to read existing detail file, will crawl all firms: %s", exc)
        return set()
    if "firm_id" not in df.columns:
        return set()
    return set(df["firm_id"].dropna().astype(str))


def _load_vulnerability_cache_file(path: Path) -> dict[str, dict[str, Any]]:
    if not path.exists():
        return {}
    try:
        df = pd.read_csv(path, dtype=str).fillna("")
    except Exception as exc:
        logger.warning("Failed to read vulnerability cache from %s: %s", path, exc)
        return {}
    if "vuln_id" not in df.columns:
        return {}

    cache: dict[str, dict[str, Any]] = {}
    for row in df.to_dict(orient="records"):
        vuln_id = str(row.get("vuln_id", ""))
        if vuln_id:
            cache[vuln_id] = row
    return cache


def load_vulnerability_cache(output_path: Path) -> dict[str, dict[str, Any]]:
    cache: dict[str, dict[str, Any]] = {}
    for path in {VULNERABILITIES_FILE, output_path}:
        cache.update(_load_vulnerability_cache_file(path))
    return cache


def load_firms() -> pd.DataFrame:
    if not FIRMS_FILE.exists():
        raise FileNotFoundError(f"{FIRMS_FILE} does not exist. Run crawl_firms.py first.")
    df = pd.read_csv(FIRMS_FILE, dtype={"firm_id": str})
    required_columns = {"firm_id", "firm_name", "firm_url"}
    missing = required_columns - set(df.columns)
    if missing:
        raise ValueError(f"{FIRMS_FILE} missing required columns: {sorted(missing)}")
    return df


def parse_max_page(soup: BeautifulSoup) -> int:
    max_page = 1
    for link in soup.select("ul.am-pagination a[href*='page=']"):
        href = link.get("href", "")
        parsed = urlparse(href)
        page_values = parse_qs(parsed.query).get("page", [])
        if not page_values and href.startswith("?page="):
            page_values = [href.split("=", 1)[1]]
        for value in page_values:
            try:
                max_page = max(max_page, int(value))
            except ValueError:
                continue
    return max_page


def parse_distribution_json(soup: BeautifulSoup, script_id: str) -> str:
    script = soup.select_one(f"script#{script_id}")
    return clean_text(script.get_text(" ", strip=True)) if script else ""


def parse_summary(soup: BeautifulSoup, firm: dict[str, Any], crawled_pages: int) -> dict[str, Any]:
    firm_name = str(firm.get("firm_name", ""))
    total_count = ""
    fix_rate = ""

    heading = soup.select_one(".am-u-sm-centered h2")
    if heading:
        heading_text = clean_text(heading.get_text(" ", strip=True))
        if "\u5f00\u53d1\u5546\u540d\u79f0\uff1a" in heading_text:
            firm_name = heading_text.split("\u5f00\u53d1\u5546\u540d\u79f0\uff1a", 1)[1].strip()

    stats = soup.select_one(".am-u-sm-centered h3")
    if stats:
        stats_text = clean_text(stats.get_text(" ", strip=True))
        total_match = re.search(r"\u603b\u6570\uff1a\s*(\d+)", stats_text)
        fix_match = re.search(r"\u4fee\u590d\u7387\uff1a\s*([0-9.]+%)", stats_text)
        total_count = total_match.group(1) if total_match else ""
        fix_rate = fix_match.group(1) if fix_match else ""

    return {
        "firm_id": str(firm.get("firm_id", "")),
        "firm_name": firm_name,
        "firm_url": str(firm.get("firm_url", "")),
        "official_url": "",
        "description": "",
        "total_count": total_count,
        "fix_rate": fix_rate,
        "level_distribution": parse_distribution_json(soup, "pie_chart_data"),
        "type_distribution": parse_distribution_json(soup, "rose_pie_chart_data"),
        "crawled_pages": crawled_pages,
    }


def blank_vulnerability(source_firm_id: str = "") -> dict[str, Any]:
    return {column: "" for column in VULNERABILITY_COLUMNS} | {"source_firm_id": source_firm_id}


def parse_vulnerability_row(row: Tag, firm: dict[str, Any]) -> dict[str, Any] | None:
    cells = row.find_all(["td", "th"])
    if len(cells) < 4:
        return None

    title_link = row.select_one('a[href*="/post/"]')
    if not title_link:
        return None

    post_href = title_link.get("href", "")
    vuln_id = extract_vuln_id(post_href)
    title = clean_text(title_link.get_text(" ", strip=True))
    if not vuln_id or not title:
        return None

    author_link = row.select_one('a[href*="/profile/"]')
    author_href = author_link.get("href", "") if author_link else ""
    level_badge = row.select_one(".am-badge")

    record = blank_vulnerability(str(firm.get("firm_id", "")))
    record.update(
        {
            "vuln_id": vuln_id,
            "title": title,
            "school_name": infer_school_name(title),
            "submit_time": clean_text(cells[0].get_text(" ", strip=True)),
            "developer": str(firm.get("firm_name", "")),
            "developer_id": str(firm.get("firm_id", "")),
            "author": clean_text(author_link.get_text(" ", strip=True)) if author_link else clean_text(cells[3].get_text(" ", strip=True)),
            "author_id": extract_author_id(author_href),
            "level": clean_text(level_badge.get_text(" ", strip=True)) if level_badge else clean_text(cells[2].get_text(" ", strip=True)),
            "vuln_type": infer_vuln_type(title),
        }
    )
    return record


def parse_vulnerabilities(soup: BeautifulSoup, firm: dict[str, Any]) -> list[dict[str, Any]]:
    table = soup.select_one("table.minos-list")
    if not table:
        logger.warning("No vulnerability table found for firm_id=%s", firm.get("firm_id"))
        return []

    vulnerabilities: list[dict[str, Any]] = []
    for row in table.select("tr.row"):
        try:
            vulnerability = parse_vulnerability_row(row, firm)
            if vulnerability:
                vulnerabilities.append(vulnerability)
        except CookieExpiredError:
            raise
        except Exception as exc:
            logger.exception("Failed to parse vulnerability row for firm_id=%s: %s", firm.get("firm_id"), exc)
    return vulnerabilities


def append_csv(path: Path | str, rows: list[dict[str, Any]], columns: list[str]) -> None:
    path = Path(path)
    if not rows:
        return
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    df = pd.DataFrame(rows)
    df = df.reindex(columns=columns)
    df.to_csv(path, mode="a", header=not path.exists(), index=False, encoding="utf-8-sig")


def append_new_vulnerabilities(
    vulnerabilities: list[dict[str, Any]],
    cache: dict[str, dict[str, Any]],
    output_path: Path,
) -> list[dict[str, Any]]:
    new_rows: list[dict[str, Any]] = []
    seen_this_run: set[str] = set()

    for vulnerability in vulnerabilities:
        vuln_id = str(vulnerability.get("vuln_id", ""))
        if not vuln_id or vuln_id in cache or vuln_id in seen_this_run:
            continue

        record = {column: vulnerability.get(column, "") for column in VULNERABILITY_COLUMNS}
        new_rows.append(record)
        cache[vuln_id] = record
        seen_this_run.add(vuln_id)

    append_csv(output_path, new_rows, VULNERABILITY_COLUMNS)
    return new_rows


def crawl_one_firm(
    firm: dict[str, Any],
    vuln_cache: dict[str, dict[str, Any]],
    output_path: Path,
) -> tuple[dict[str, Any] | None, list[dict[str, Any]]]:
    firm_id = str(firm.get("firm_id", ""))
    firm_url = str(firm.get("firm_url", ""))
    if not firm_url:
        logger.warning("Skip firm_id=%s because firm_url is empty", firm_id)
        return None, []

    logger.info("Crawling firm_id=%s firm_name=%s", firm_id, firm.get("firm_name", ""))
    first_soup = safe_request(firm_url)
    if first_soup is None:
        logger.error("Failed to crawl firm first page: firm_id=%s", firm_id)
        return None, []

    max_page = parse_max_page(first_soup)
    all_vulnerabilities = parse_vulnerabilities(first_soup, firm)

    for page in range(2, max_page + 1):
        page_url = append_page_param(firm_url, page)
        logger.info("Crawling firm_id=%s vulnerability page %s/%s", firm_id, page, max_page)
        soup = safe_request(page_url)
        if soup is None:
            logger.error("Skip firm_id=%s page=%s because request failed", firm_id, page)
            continue
        all_vulnerabilities.extend(parse_vulnerabilities(soup, firm))

    new_vulnerabilities = append_new_vulnerabilities(all_vulnerabilities, vuln_cache, output_path)
    detail = parse_summary(first_soup, firm, max_page)
    return detail, new_vulnerabilities


def crawl_firm_details(limit: int | None = None, output_path=VULNERABILITIES_FILE) -> None:
    output_path = Path(output_path)
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    firms_df = load_firms()
    if limit is not None:
        if limit < 1:
            raise ValueError("--limit must be greater than or equal to 1")
        firms_df = firms_df.head(limit)
        logger.info("Limit enabled: crawling first %s firm(s) from firms.csv", limit)

    crawled_ids = load_existing_firm_ids()
    vuln_cache = load_vulnerability_cache(output_path)
    logger.info(
        "Loaded %s firms, %s already crawled, %s cached vulnerabilities, output=%s",
        len(firms_df),
        len(crawled_ids),
        len(vuln_cache),
        output_path,
    )

    for _, firm_series in firms_df.iterrows():
        firm = firm_series.fillna("").to_dict()
        firm["firm_id"] = str(firm.get("firm_id", ""))
        if firm["firm_id"] in crawled_ids:
            logger.info("Skip crawled firm_id=%s", firm["firm_id"])
            continue

        try:
            detail, vulnerabilities = crawl_one_firm(firm, vuln_cache, output_path)
            if detail is None:
                continue
            append_csv(DETAILS_FILE, [detail], DETAIL_COLUMNS)
            crawled_ids.add(firm["firm_id"])
            logger.info(
                "Saved firm_id=%s detail and %s new vulnerabilities",
                firm["firm_id"],
                len(vulnerabilities),
            )
        except CookieExpiredError:
            logger.error("Stop crawling because cookie is expired. Update .env and retry.")
            raise
        except Exception as exc:
            logger.exception("Failed to crawl firm_id=%s: %s", firm.get("firm_id"), exc)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Crawl EduSRC company detail pages.")
    parser.add_argument(
        "--limit",
        type=int,
        default=None,
        help="Limit how many firms to crawl from firms.csv, for example --limit 5.",
    )
    parser.add_argument(
        "--vuln-output",
        default=str(VULNERABILITIES_FILE),
        help="Output CSV path for vulnerabilities. Use this when the default file is locked.",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    crawl_firm_details(
        limit=args.limit,
        output_path=args.vuln_output,
    )


if __name__ == "__main__":
    main()
