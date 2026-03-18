# utils_bip.py
# ---------------------------------------------------------------
# Utilities for OTBI-convention extraction/structuring.
# - Safe names/paths
# - ZIP-like extraction
# - Scanning by extensions
# - Parsing *_datamodel.xdm → datasets & valueSets SQL
# - Writing SQL files (datasets/*.sql and lv_*.sql)
# - Parsing ~metadata.meta → original BIP catalog path
# - Parsing ~security.sec → folder permission report
# - Zipping a folder
# - Unique-folder creation with _1, _2... suffixes
# ---------------------------------------------------------------

from __future__ import annotations

import io
import os
import re
import urllib.parse
import zipfile
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from lxml import etree


# ---------- naming & paths ----------

def safe_name(name: str) -> str:
    name = (name or "").strip()
    name = re.sub(r"[^\w\-.]+", "_", name, flags=re.UNICODE)
    name = re.sub(r"_+", "_", name)
    return name.strip("._") or "unnamed"


def safe_path_from_rel(rel_dir: Path) -> Path:
    """Sanitize each part of a relative path to be filesystem-safe."""
    parts: List[str] = []
    for part in rel_dir.parts:
        if part in (".", ""):
            continue
        parts.append(safe_name(part))
    return Path(*parts) if parts else Path(".")


def unique_subdir(parent: Path, name: str) -> Path:
    """Create a unique subdirectory (name, name_1, name_2, ...)."""
    base = safe_name(name)
    target = parent / base
    i = 1
    while target.exists():
        target = parent / f"{base}_{i}"
        i += 1
    target.mkdir(parents=True, exist_ok=True)
    return target


# ---------- extraction / search ----------

def extract_ziplike(file_obj, dest_dir: Path) -> None:
    """Extract a ziplike (.xdmz/.xdrz/.xdoz/.zip) into dest_dir."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(file_obj) as zf:
        zf.extractall(dest_dir)


def find_by_ext(base_dir: Path, exts: tuple[str, ...]) -> List[Path]:
    """Recursively find files with the given extensions (case-insensitive)."""
    results: List[Path] = []
    loexts = tuple(e.lower() for e in exts)
    for root, _, files in os.walk(base_dir):
        for f in files:
            if f.lower().endswith(loexts):
                results.append(Path(root) / f)
    results.sort(key=lambda p: p.as_posix())
    return results


def find_datamodel_files(base_dir: Path) -> List[Path]:
    """Find *_datamodel.xdm files (case-insensitive)."""
    out: List[Path] = []
    for root, _, files in os.walk(base_dir):
        for f in files:
            if f.lower().endswith("_datamodel.xdm"):
                out.append(Path(root) / f)
    out.sort(key=lambda p: p.as_posix())
    return out


# ---------- parsing ----------

def parse_datamodel_xdm(xdm_path: Path) -> Tuple[List[Tuple[str, str]], List[Tuple[str, str]]]:
    """
    Returns:
      - datasets:  [(dataset_name, sql_text), ...]
      - valuesets: [(valueset_id, sql_text), ...]
    Uses local-name() to ignore namespaces.
    """
    parser = etree.XMLParser(remove_blank_text=False, recover=True)
    tree = etree.parse(str(xdm_path), parser)
    root = tree.getroot()

    datasets: List[Tuple[str, str]] = []
    for ds in root.xpath(".//*[local-name()='dataSets']/*[local-name()='dataSet']"):
        ds_name = safe_name(ds.get("name") or "Dataset")
        sql_nodes = ds.xpath("./*[local-name()='sql']")
        sql_texts = [(sn.text or "").strip() for sn in sql_nodes if (sn.text or "").strip()]
        if sql_texts:
            datasets.append((ds_name, "\n\n".join(sql_texts)))

    valuesets: List[Tuple[str, str]] = []
    for vs in root.xpath(".//*[local-name()='valueSets']/*[local-name()='valueSet']"):
        vs_id = safe_name(vs.get("id") or "ValueSet")
        sql_nodes = vs.xpath("./*[local-name()='sql']")
        sql_texts = [(sn.text or "").strip() for sn in sql_nodes if (sn.text or "").strip()]
        if sql_texts:
            valuesets.append((vs_id, "\n\n".join(sql_texts)))

    return datasets, valuesets


# ---------- writing ----------

def write_sql_otbi(out_dir: Path,
                   datasets: List[Tuple[str, str]],
                   valuesets: List[Tuple[str, str]],
                   header_title: str | None = None) -> List[Path]:
    """
    OTBI convention:
      out_dir/
        <DATASET>.sql
        lv_<VALUESET>.sql
    (no nested datasets/valuesets folders)
    """
    created: List[Path] = []
    out_dir.mkdir(parents=True, exist_ok=True)

    header = ""
    if header_title:
        header = (
            f"-- {header_title}\n" 
        )

    for name, sql in datasets:
        p = out_dir / f"{name}.sql"
        p.write_text(header + sql.strip() + "\n", encoding="utf-8")
        created.append(p)

    for vid, sql in valuesets:
        p = out_dir / f"lv_{vid}.sql"
        p.write_text(header + sql.strip() + "\n", encoding="utf-8")
        created.append(p)

    return created


# ---------- BIP metadata & security ----------

def parse_metadata_meta(content: bytes) -> Dict[str, str]:
    """
    Parse ~metadata.meta XML.
    Returns dict with 'path' (decoded catalog path) and 'description'.
    """
    result: Dict[str, str] = {"path": "", "description": ""}
    try:
        root = etree.fromstring(content, etree.XMLParser(recover=True))
        for entry in root.findall(".//entry"):
            key_el = entry.find("key")
            val_el = entry.find("value")
            if key_el is None or val_el is None:
                continue
            key = (key_el.text or "").strip()
            val = (val_el.text or "").strip()
            if key == "path":
                result["path"] = urllib.parse.unquote_plus(val)
            elif key == "DESCRIPTION":
                result["description"] = val
    except Exception:
        pass
    return result


def parse_security_sec(content: bytes) -> List[Dict[str, str]]:
    """
    Parse ~security.sec XML.
    Returns list of {role, path, permissions}.
    """
    entries: List[Dict[str, str]] = []
    try:
        root = etree.fromstring(content, etree.XMLParser(recover=True))
        for policy in root.findall(".//policy"):
            role = policy.get("roleDisplayName") or policy.get("rolename") or ""
            for fp in policy.findall(".//folderPermission"):
                allow = fp.find("allow")
                if allow is not None:
                    raw_perms = allow.get("permissions", "")
                    perms = [p.strip() for p in re.split(r"[,;\s]+", raw_perms) if p.strip()]
                    entries.append({
                        "role": role,
                        "path": allow.get("path", ""),
                        "permissions": ", ".join(perms),
                    })
    except Exception:
        pass
    return entries


def collect_bip_extras(src_dir: Path) -> Tuple[Dict[str, str], List[Dict[str, str]]]:
    """
    Walk src_dir for ~metadata.meta and ~security.sec files.
    Returns:
      - catalog_paths: {folder_posix → original_catalog_path}
      - security_entries: list of {folder, role, path, permissions}
    """
    catalog_paths: Dict[str, str] = {}
    security_entries: List[Dict[str, str]] = []

    for root_str, _, files in os.walk(src_dir):
        folder = Path(root_str)
        rel = folder.relative_to(src_dir).as_posix()

        for fname in files:
            fpath = folder / fname
            if fname == "~metadata.meta":
                try:
                    meta = parse_metadata_meta(fpath.read_bytes())
                    if meta.get("path"):
                        catalog_paths[rel] = meta["path"]
                except Exception:
                    pass
            elif fname == "~security.sec":
                try:
                    entries = parse_security_sec(fpath.read_bytes())
                    for e in entries:
                        security_entries.append({"folder": rel, **e})
                except Exception:
                    pass

    return catalog_paths, security_entries


def write_security_report(out_dir: Path, entries: List[Dict[str, str]]) -> Optional[Path]:
    """Write a consolidated security_report.txt in out_dir."""
    if not entries:
        return None
    lines = ["BIP Security Report", "=" * 60, ""]
    current_path = None
    for e in sorted(entries, key=lambda x: (x.get("path", ""), x.get("role", ""))):
        if e.get("path") != current_path:
            current_path = e.get("path", "")
            lines += [f"Folder: {current_path}", "-" * 40]
        lines.append(f"  Role        : {e.get('role', '')}")
        lines.append(f"  Permissions : {e.get('permissions', '')}")
        lines.append("")
    p = out_dir / "security_report.txt"
    p.write_text("\n".join(lines), encoding="utf-8")
    return p


# ---------- packaging ----------

def zip_folder(folder: Path) -> bytes:
    """Zip the given folder (return bytes in-memory)."""
    bio = io.BytesIO()
    with zipfile.ZipFile(bio, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for root, _, files in os.walk(folder):
            for fn in files:
                full = Path(root) / fn
                zf.write(full, full.relative_to(folder))
    bio.seek(0)
    return bio.read()
