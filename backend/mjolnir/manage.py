"""Administration from the command line: python -m mjolnir.manage operator-key <name>"""
from __future__ import annotations

import argparse
import asyncio

from mjolnir.db import database
from mjolnir.services import access


async def _operator_key(name: str) -> str:
    async with database.sessions() as db:
        return await access.create_operator_key(db, name)


def main() -> None:
    parser = argparse.ArgumentParser(prog="python -m mjolnir.manage")
    commands = parser.add_subparsers(dest="command", required=True)
    key = commands.add_parser("operator-key", help="create a key that manages tenants")
    key.add_argument("name")
    args = parser.parse_args()
    print(asyncio.run(_operator_key(args.name)))


if __name__ == "__main__":
    main()
