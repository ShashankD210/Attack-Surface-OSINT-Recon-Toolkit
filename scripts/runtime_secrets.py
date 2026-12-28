"""Runtime secret lookup for environment and mounted secret-manager credentials."""
from __future__ import annotations
import os
from pathlib import Path


def get_secret(name: str, *, required: bool = True) -> str | None:
    if not isinstance(name, str) or not name or any(c not in "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_" for c in name):
        raise ValueError("secret name must be an uppercase environment-style identifier")
    value = os.environ.get(name)
    if value:
        return value
    directory = os.environ.get("AST_CREDENTIALS_DIR", "").strip()
    if directory:
        try:
            value = (Path(directory) / name).read_text(encoding="utf-8").strip()
        except FileNotFoundError:
            value = ""
        if value:
            return value
    if required:
        raise RuntimeError(f"required secret {name} is not available")
    return None
