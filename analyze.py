from __future__ import annotations

from config import DATA_DIR
from utils import logger


def main() -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    logger.info("analyze.py will be implemented after vulnerabilities.csv format is fixed.")


if __name__ == "__main__":
    main()
