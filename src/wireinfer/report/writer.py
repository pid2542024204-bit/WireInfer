"""Non-destructive report file writing."""

from __future__ import annotations

import os
import tempfile
from pathlib import Path


def write_report(
    path: str | Path,
    content: str,
    *,
    overwrite: bool = False,
    create_parents: bool = True,
) -> Path:
    """Write report text, refusing to replace an existing target by default.

    Parent creation is limited to the parent of the caller-provided target.
    Explicit overwrites use a same-directory temporary file followed by
    :func:`os.replace`, so readers never observe a partially rewritten report.
    """

    if not isinstance(content, str):
        raise TypeError("report content must be text")
    target = Path(path)
    parent = target.parent
    if create_parents:
        parent.mkdir(parents=True, exist_ok=True)
    elif not parent.is_dir():
        raise FileNotFoundError(
            f"report parent directory does not exist: {parent}; "
            "create it or pass create_parents=True"
        )
    if target.is_dir():
        raise IsADirectoryError(f"report target is a directory: {target}")

    if not overwrite:
        try:
            with target.open("x", encoding="utf-8", newline="\n") as stream:
                stream.write(content)
        except FileExistsError as exc:
            raise FileExistsError(
                f"report target already exists: {target}; pass overwrite=True to replace it"
            ) from exc
        return target

    descriptor, temporary_name = tempfile.mkstemp(
        dir=parent,
        prefix=f".{target.name}.",
        suffix=".tmp",
        text=True,
    )
    temporary = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, target)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise
    return target
