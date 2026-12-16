"""Validate and package the ThreatFusion AI Chrome MV3 extension into a clean release zip."""

from __future__ import annotations

import json
import sys
import zipfile
from pathlib import Path
from typing import List

PROJECT_ROOT = Path(__file__).resolve().parent.parent
EXT_DIR = PROJECT_ROOT / "chrome_extension"
DIST_DIR = PROJECT_ROOT / "dist"

ALLOWED_RUNTIME_DIRS = {
    "assets",
    "background",
    "content",
    "dashboard",
    "popup",
    "services",
    "warning",
}
FORBIDDEN_PATH_PARTS = {"tests", "__pycache__", ".git", ".venv", "node_modules"}
FORBIDDEN_SUFFIXES = {".test.js", ".test.mjs", ".log", ".tmp", ".md"}
FORBIDDEN_FILENAMES = {".DS_Store", "Thumbs.db", ".env", "README.md"}
FORBIDDEN_PERMISSIONS = {"declarativeNetRequestFeedback"}


def validate_manifest() -> dict:
    manifest_path = EXT_DIR / "manifest.json"
    if not manifest_path.exists():
        raise FileNotFoundError(f"Missing manifest.json at {manifest_path}")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

    if manifest.get("manifest_version") != 3:
        raise ValueError("manifest_version must be 3")

    perms = set(manifest.get("permissions", []))
    for req in ("storage", "tabs", "webNavigation", "declarativeNetRequest"):
        if req not in perms:
            raise ValueError(f"Missing required permission: {req}")
    bad_perms = perms & FORBIDDEN_PERMISSIONS
    if bad_perms:
        raise ValueError(f"Development/debug permissions not allowed in release package: {sorted(bad_perms)}")

    # Verify referenced files exist
    referenced: List[str] = []
    sw = manifest.get("background", {}).get("service_worker")
    if sw:
        referenced.append(sw)
    popup = manifest.get("action", {}).get("default_popup")
    if popup:
        referenced.append(popup)
    for icon_path in (manifest.get("icons") or {}).values():
        referenced.append(icon_path)
    for icon_path in (manifest.get("action", {}).get("default_icon") or {}).values():
        referenced.append(icon_path)
    for cs in manifest.get("content_scripts", []):
        referenced.extend(cs.get("js", []))
        referenced.extend(cs.get("css", []))
    for war in manifest.get("web_accessible_resources", []):
        referenced.extend(war.get("resources", []))

    for rel in referenced:
        target = EXT_DIR / rel
        if not target.exists():
            raise FileNotFoundError(f"Manifest references missing file: {rel}")

    return manifest


def collect_release_files() -> List[Path]:
    files: List[Path] = [EXT_DIR / "manifest.json"]
    for p in sorted(EXT_DIR.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(EXT_DIR)
        if rel == Path("manifest.json"):
            continue
        if rel.parts[0] not in ALLOWED_RUNTIME_DIRS:
            continue
        if any(part in FORBIDDEN_PATH_PARTS for part in rel.parts):
            continue
        if rel.name in FORBIDDEN_FILENAMES or rel.name.startswith(".env"):
            continue
        if any(rel.name.endswith(suf) for suf in FORBIDDEN_SUFFIXES):
            continue
        files.append(p)
    return files


def package_extension(output_dir: Path = DIST_DIR) -> Path:
    manifest = validate_manifest()
    version = str(manifest.get("version", "1.0.0")).strip()
    release_files = collect_release_files()

    output_dir.mkdir(parents=True, exist_ok=True)
    zip_path = output_dir / f"threatfusion-extension-v{version}.zip"

    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for fpath in release_files:
            arcname = fpath.relative_to(EXT_DIR).as_posix()
            zf.write(fpath, arcname)

    # Verify archive contains zero forbidden entries
    with zipfile.ZipFile(zip_path, "r") as zf:
        names = zf.namelist()
        for name in names:
            parts = Path(name).parts
            if any(part in FORBIDDEN_PATH_PARTS for part in parts):
                raise AssertionError(f"Forbidden directory leaked into release archive: {name}")
            if Path(name).name in FORBIDDEN_FILENAMES or name.endswith(".test.mjs") or name.endswith(".md"):
                raise AssertionError(f"Forbidden file leaked into release archive: {name}")
        if "manifest.json" not in names:
            raise AssertionError("manifest.json missing from release archive")

    print(
        json.dumps(
            {
                "ok": True,
                "version": version,
                "archive": str(zip_path),
                "file_count": len(names),
                "files": names,
            },
            indent=2,
        )
    )
    return zip_path


if __name__ == "__main__":
    package_extension()
