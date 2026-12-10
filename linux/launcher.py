#!/usr/bin/python3 -I
"""Launch one vpsops-managed service from a root-owned argv descriptor.

The systemd unit supplies only an absolute descriptor path.  This launcher
never invokes a shell, never expands environment variables, and replaces
itself with the exact argv stored in the validated descriptor.
"""

from __future__ import annotations

import json
import os
import re
import stat
import sys
from pathlib import Path
from typing import Any, Sequence


SCHEMA = "vpsops.managed-launch.v1"
SERVICE_ID_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,29}[a-z0-9])?$")
DESCRIPTOR_RE = re.compile(
    r"^/srv/([a-z0-9](?:[a-z0-9-]{0,29}[a-z0-9])?)/ops/managed-services/"
    r"([a-z0-9](?:[a-z0-9-]{0,29}[a-z0-9])?)\.json$"
)


class LauncherError(RuntimeError):
    pass


def _safe_text(value: Any, *, field: str, limit: int = 500) -> str:
    if (
        not isinstance(value, str)
        or not value
        or len(value) > limit
        or any(ord(char) < 32 or ord(char) == 127 for char in value)
    ):
        raise LauncherError(f"descriptor field {field} is invalid")
    return value


def load_descriptor(
    path: Path,
    *,
    expected_owner_uid: int = 0,
    expected_group_gid: int | None = None,
) -> dict[str, Any]:
    path_text = str(path)
    match = DESCRIPTOR_RE.fullmatch(path_text)
    if not match or not path.is_absolute():
        raise LauncherError("descriptor path is outside the managed directory")
    if path.is_symlink():
        raise LauncherError("descriptor must not be a symlink")
    try:
        file_stat = path.stat()
    except OSError as exc:
        raise LauncherError("descriptor is not readable") from exc
    if not stat.S_ISREG(file_stat.st_mode):
        raise LauncherError("descriptor is not a regular file")
    if file_stat.st_uid != expected_owner_uid or file_stat.st_mode & 0o022:
        raise LauncherError("descriptor ownership or permissions are unsafe")
    if expected_group_gid is not None and file_stat.st_gid != expected_group_gid:
        raise LauncherError("descriptor group does not match the service group")
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise LauncherError("descriptor JSON is invalid") from exc
    if not isinstance(raw, dict) or set(raw) != {"schema", "service_id", "working_directory", "argv"}:
        raise LauncherError("descriptor fields are invalid")
    if raw.get("schema") != SCHEMA:
        raise LauncherError("descriptor schema is unsupported")
    service_id = _safe_text(raw.get("service_id"), field="service_id", limit=31)
    if not SERVICE_ID_RE.fullmatch(service_id) or service_id != match.group(2):
        raise LauncherError("descriptor service identity does not match its filename")
    working_directory = _safe_text(raw.get("working_directory"), field="working_directory")
    expected_working_directory = f"/srv/{match.group(1)}/apps/{service_id}/app"
    if working_directory != expected_working_directory:
        raise LauncherError("descriptor working directory is outside the managed application root")
    argv_raw = raw.get("argv")
    if not isinstance(argv_raw, list) or not 1 <= len(argv_raw) <= 32:
        raise LauncherError("descriptor argv is invalid")
    argv = [_safe_text(item, field="argv", limit=500) for item in argv_raw]
    if not Path(argv[0]).is_absolute():
        raise LauncherError("descriptor executable must be absolute")
    return {
        "schema": SCHEMA,
        "service_id": service_id,
        "working_directory": working_directory,
        "argv": argv,
    }


def main(argv: Sequence[str] | None = None) -> int:
    actual = list(sys.argv[1:] if argv is None else argv)
    if len(actual) != 1:
        print("managed launcher requires one descriptor", file=sys.stderr)
        return 2
    try:
        descriptor = load_descriptor(
            Path(actual[0]),
            expected_owner_uid=0,
            expected_group_gid=os.getgid(),
        )
        os.chdir(descriptor["working_directory"])
        os.execv(descriptor["argv"][0], descriptor["argv"])
    except (LauncherError, OSError) as exc:
        print(f"managed launcher refused to start: {exc}", file=sys.stderr)
        return 126
    return 126


if __name__ == "__main__":
    raise SystemExit(main())
