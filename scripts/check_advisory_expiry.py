"""Enforce the owner's time limits for temporary advisory exceptions in rust/deny.toml."""

import sys
import tomllib
from datetime import date, datetime, timezone
from pathlib import Path

EXPIRES_ON = {
    "RUSTSEC-2026-0620": date(2027, 1, 1),
    "RUSTSEC-2026-0173": date(2027, 3, 31),
}


def expired_ignores(policy, today):
    ignored = {
        entry if isinstance(entry, str) else entry.get("id")
        for entry in policy["advisories"].get("ignore", [])
    }
    return sorted(
        advisory
        for advisory in ignored
        if advisory not in EXPIRES_ON or today >= EXPIRES_ON[advisory]
    )


if __name__ == "__main__":
    policy = tomllib.loads((Path(__file__).resolve().parents[1] / "rust" / "deny.toml").read_text())
    expired = expired_ignores(policy, datetime.now(timezone.utc).date())
    if expired:
        print(f"Expired or undated advisory exceptions: {', '.join(expired)}", file=sys.stderr)
        sys.exit(1)
