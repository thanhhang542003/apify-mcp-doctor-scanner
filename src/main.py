"""Apify Actor wrapper for MCP Doctor Scanner."""
from __future__ import annotations

from apify import Actor
from .scanner import run_scanner_job


async def main() -> None:
    async with Actor:
        actor_input = await Actor.get_input() or {}
        Actor.log.info("Running MCP Doctor static security scan")
        items = run_scanner_job(actor_input)
        for item in items:
            await Actor.push_data(item)
            try:
                charge = await Actor.charge(event_name="mcp-config-scanned", count=1)
                if getattr(charge, "event_charge_limit_reached", False):
                    Actor.log.warning("Spending limit reached, stopping further scans.")
                    break
            except Exception:
                pass
        Actor.log.info(f"Completed scan: {len(items)} dataset items pushed")
