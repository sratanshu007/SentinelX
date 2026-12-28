from __future__ import annotations

import asyncio
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "apps" / "api" / "src"))

from sentinelx_api.core.config import get_settings  # noqa: E402
from sentinelx_api.db.session import dispose_engine, get_session_factory  # noqa: E402
from sentinelx_api.services.seed_service import ensure_seed_data  # noqa: E402


async def main() -> None:
    settings = get_settings()
    async with get_session_factory()() as db:
        res = await ensure_seed_data(db, settings)
        print("Seed status:", res)
    await dispose_engine()


if __name__ == "__main__":
    asyncio.run(main())
