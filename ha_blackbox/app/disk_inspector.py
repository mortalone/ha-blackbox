from __future__ import annotations

import os
import time
from pathlib import Path

STORAGE_ROOTS: dict[str, Path] = {
    "homeassistant": Path("/homeassistant"),
    "addon_configs": Path("/addon_configs"),
    "backup": Path("/backup"),
    "media": Path("/media"),
    "share": Path("/share"),
}

_TRAP_SUFFIXES = (".bak", ".corrupt", ".tar", ".tar.gz", ".tgz", ".zip")


def resolve_subpath(root_path: Path, subpath: str = "") -> Path:
    """Resolve a user-supplied relative subpath strictly inside root_path."""
    raw = (subpath or "").strip().replace("\\", "/")
    if raw.startswith("/") or raw.startswith("~"):
        raise ValueError("Invalid subpath: absolute paths are not allowed")
    parts = [p for p in raw.split("/") if p and p != "."]
    if any(p == ".." for p in parts):
        raise ValueError("Invalid subpath: parent directory traversal is not allowed")

    root_resolved = root_path.resolve()
    clean_sub = "/".join(parts)
    target = (root_resolved / clean_sub).resolve() if clean_sub else root_resolved
    if target != root_resolved and root_resolved not in target.parents:
        raise ValueError("Invalid subpath: path escapes storage root")
    return target


def _scan_dir_stats(
    dir_path: Path,
    base_path: Path,
    depth: int,
    max_depth: int,
    state: dict,
    largest_files: list[dict],
) -> tuple[int, int, int, float]:
    """Recursively collect size, file count, dir count, and newest mtime for a directory.

    Reads filesystem metadata only (never file contents) and never follows symlinks.
    """
    total_bytes = 0
    file_count = 0
    dir_count = 0
    newest_mtime = 0.0

    try:
        with os.scandir(dir_path) as it:
            for entry in it:
                if state["entries"] >= state["max_entries"]:
                    state["truncated"] = True
                    break
                state["entries"] += 1
                try:
                    if entry.is_symlink():
                        continue
                    stat = entry.stat(follow_symlinks=False)
                    mtime = float(stat.st_mtime)
                    if mtime > newest_mtime:
                        newest_mtime = mtime
                    if entry.is_file(follow_symlinks=False):
                        size = int(stat.st_size)
                        total_bytes += size
                        file_count += 1
                        rel = os.path.relpath(entry.path, base_path).replace("\\", "/")
                        largest_files.append({
                            "path": rel,
                            "bytes": size,
                            "mtime_ts": mtime,
                        })
                    elif entry.is_dir(follow_symlinks=False):
                        dir_count += 1
                        if depth < max_depth:
                            sub_b, sub_f, sub_d, sub_m = _scan_dir_stats(
                                Path(entry.path),
                                base_path,
                                depth + 1,
                                max_depth,
                                state,
                                largest_files,
                            )
                            total_bytes += sub_b
                            file_count += sub_f
                            dir_count += sub_d
                            if sub_m > newest_mtime:
                                newest_mtime = sub_m
                except OSError:
                    continue
    except OSError:
        pass

    return total_bytes, file_count, dir_count, newest_mtime


def scan_root(
    root_path: Path,
    subpath: str = "",
    limit: int = 25,
    max_depth: int = 3,
    max_entries: int = 50000,
) -> dict:
    """Return metadata-only size breakdown for immediate children and largest files."""
    started = time.perf_counter()
    target = resolve_subpath(root_path, subpath)
    if not target.exists():
        raise FileNotFoundError(f"Path not found: {subpath or '.'}")
    if not target.is_dir():
        raise ValueError("Target subpath must be a directory")

    limit = max(1, min(int(limit), 100))
    max_depth = max(1, min(int(max_depth), 6))
    max_entries = max(100, int(max_entries))

    state = {"entries": 0, "max_entries": max_entries, "truncated": False}
    top_entries: list[dict] = []
    largest_files: list[dict] = []
    total_bytes = 0
    file_count = 0
    dir_count = 0

    try:
        with os.scandir(target) as it:
            for entry in it:
                if state["entries"] >= state["max_entries"]:
                    state["truncated"] = True
                    break
                state["entries"] += 1
                try:
                    if entry.is_symlink():
                        continue
                    stat = entry.stat(follow_symlinks=False)
                    mtime = float(stat.st_mtime)
                    if entry.is_file(follow_symlinks=False):
                        size = int(stat.st_size)
                        total_bytes += size
                        file_count += 1
                        rel = os.path.relpath(entry.path, target).replace("\\", "/")
                        top_entries.append({
                            "name": entry.name,
                            "path": rel,
                            "type": "file",
                            "bytes": size,
                            "file_count": 1,
                            "dir_count": 0,
                            "mtime_ts": mtime,
                        })
                        largest_files.append({
                            "path": rel,
                            "bytes": size,
                            "mtime_ts": mtime,
                        })
                    elif entry.is_dir(follow_symlinks=False):
                        dir_count += 1
                        sub_b, sub_f, sub_d, sub_m = _scan_dir_stats(
                            Path(entry.path),
                            target,
                            1,
                            max_depth,
                            state,
                            largest_files,
                        )
                        total_bytes += sub_b
                        file_count += sub_f
                        dir_count += sub_d
                        rel = os.path.relpath(entry.path, target).replace("\\", "/")
                        top_entries.append({
                            "name": entry.name,
                            "path": rel,
                            "type": "dir",
                            "bytes": sub_b,
                            "file_count": sub_f,
                            "dir_count": sub_d,
                            "mtime_ts": max(mtime, sub_m),
                        })
                except OSError:
                    continue
    except OSError:
        pass

    top_entries.sort(key=lambda item: item["bytes"], reverse=True)
    largest_files.sort(key=lambda item: item["bytes"], reverse=True)

    duration_ms = round((time.perf_counter() - started) * 1000.0, 2)
    return {
        "root": str(root_path),
        "subpath": subpath.strip().strip("/").replace("\\", "/"),
        "total_bytes": total_bytes,
        "file_count": file_count,
        "dir_count": dir_count,
        "truncated": state["truncated"],
        "duration_ms": duration_ms,
        "scanned_ts": time.time(),
        "top_entries": top_entries[:limit],
        "largest_files": largest_files[:limit],
    }


def _quick_dir_size(path: Path, max_entries: int = 25000) -> int:
    total = 0
    seen = 0
    stack = [path]
    while stack and seen < max_entries:
        current = stack.pop()
        try:
            with os.scandir(current) as it:
                for entry in it:
                    seen += 1
                    if seen >= max_entries:
                        break
                    try:
                        if entry.is_symlink():
                            continue
                        if entry.is_file(follow_symlinks=False):
                            total += int(entry.stat(follow_symlinks=False).st_size)
                        elif entry.is_dir(follow_symlinks=False):
                            stack.append(Path(entry.path))
                    except OSError:
                        continue
        except OSError:
            continue
    return total


def detect_backup_traps(
    homeassistant_path: Path,
    addon_configs_path: Path | None = None,
    *,
    bak_threshold_bytes: int = 50 * 1024 * 1024,
    www_threshold_bytes: int = 200 * 1024 * 1024,
    addon_config_threshold_bytes: int = 500 * 1024 * 1024,
) -> list[dict]:
    """Identify common oversized files/folders that inflate HA backups."""
    traps: list[dict] = []

    if homeassistant_path.exists() and homeassistant_path.is_dir():
        try:
            with os.scandir(homeassistant_path) as it:
                for entry in it:
                    try:
                        if entry.is_symlink() or not entry.is_file(follow_symlinks=False):
                            continue
                        lower = entry.name.lower()
                        if any(lower.endswith(suffix) for suffix in _TRAP_SUFFIXES):
                            size = int(entry.stat(follow_symlinks=False).st_size)
                            if size >= bak_threshold_bytes:
                                traps.append({
                                    "severity": "warning",
                                    "kind": "backup_or_archive_in_config",
                                    "path": str(entry.path).replace("\\", "/"),
                                    "bytes": size,
                                    "reason": "Large backup/archive file inside /config is re-included in every HA backup.",
                                })
                    except OSError:
                        continue
        except OSError:
            pass

        www_path = homeassistant_path / "www"
        if www_path.exists() and www_path.is_dir():
            www_bytes = _quick_dir_size(www_path)
            if www_bytes >= www_threshold_bytes:
                traps.append({
                    "severity": "warning",
                    "kind": "large_www_folder",
                    "path": str(www_path).replace("\\", "/"),
                    "bytes": www_bytes,
                    "reason": "Large /config/www folder inflates backups and exposes files publicly under /local/.",
                })

    if addon_configs_path and addon_configs_path.exists() and addon_configs_path.is_dir():
        try:
            with os.scandir(addon_configs_path) as it:
                for entry in it:
                    try:
                        if entry.is_symlink() or not entry.is_dir(follow_symlinks=False):
                            continue
                        dir_bytes = _quick_dir_size(Path(entry.path))
                        if dir_bytes >= addon_config_threshold_bytes:
                            traps.append({
                                "severity": "warning",
                                "kind": "large_addon_config",
                                "path": str(entry.path).replace("\\", "/"),
                                "bytes": dir_bytes,
                                "reason": "Large add-on config directory is included in backups when that app is selected.",
                            })
                    except OSError:
                        continue
        except OSError:
            pass

    traps.sort(key=lambda item: item["bytes"], reverse=True)
    return traps
