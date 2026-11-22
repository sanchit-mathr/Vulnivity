#!/usr/bin/env python3
"""
Standalone tool availability check.
Run this before starting Vulnivity to see which tools are installed.
"""

import asyncio
import sys
from pathlib import Path

# Add project root to path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from backend.core.tool_manager import ToolManager
from rich.console import Console
from rich.table import Table

console = Console()


async def main() -> None:
    console.print("\n[bold blue]Vulnivity Tool Check[/bold blue]\n")
    manager = ToolManager()
    tools = await manager.check_all_tools()

    table = Table(show_header=True, header_style="bold cyan")
    table.add_column("Tool", style="bold")
    table.add_column("Status")
    table.add_column("Version / Error")
    table.add_column("Notes")

    for tool in tools:
        if tool["available"]:
            status = "[green]✓ Available[/green]"
            detail = tool.get("version") or "—"
        else:
            status = "[red]✗ Missing[/red]"
            detail = tool.get("error") or "Not found"

        table.add_row(
            tool["name"],
            status,
            detail,
            tool.get("platform_notes") or "",
        )

    console.print(table)

    available_count = sum(1 for t in tools if t["available"])
    total = len(tools)
    console.print(
        f"\n[dim]{available_count}/{total} tools available.[/dim]"
        " Scans will mark missing tool modules as [yellow]Unavailable[/yellow].\n"
    )


if __name__ == "__main__":
    asyncio.run(main())
