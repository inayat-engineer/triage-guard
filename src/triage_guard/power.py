"""Keep long CPU runs alive on a laptop: wait between model calls while on low battery."""

from __future__ import annotations

import time
from pathlib import Path

POWER = Path("/sys/class/power_supply")


def on_low_battery(min_percent: int, root: Path = POWER) -> bool:
    """True only if a battery is below the limit and no mains supply is online."""
    levels, mains = [], False
    for d in root.iterdir() if root.exists() else []:
        try:
            kind = (d / "type").read_text().strip()
            if kind == "Mains":
                mains |= (d / "online").read_text().strip() == "1"
            elif kind == "Battery" and (d / "capacity").exists():
                levels.append(int((d / "capacity").read_text()))
        except (OSError, ValueError):
            continue
    return bool(levels) and not mains and min(levels) < min_percent


def wait_for_power(min_percent: int, poll_s: int = 20) -> float:
    """Block while on low battery. Returns the seconds waited. Never called during a model request,
    so a pause can't turn into a timeout that looks like an invalid answer."""
    t0 = time.monotonic()
    if not on_low_battery(min_percent):
        return 0.0
    print(f"{time.strftime('%H:%M')} on battery below {min_percent}%: waiting for the charger", flush=True)
    while on_low_battery(min_percent):
        time.sleep(poll_s)
    print(f"{time.strftime('%H:%M')} power is back", flush=True)
    return time.monotonic() - t0
