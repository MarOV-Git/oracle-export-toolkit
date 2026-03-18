# app.py
# ---------------------------------------------------------------
# Oracle Cloud Organizer — Streamlit UI
#
# Tab 1: OTBI / BI Publisher
#   Accepts .xdmz, .xdoz, .xdrz
#   Extracts SQL, templates, catalog paths, security report
#
# Tab 2: OIC / Integrations
#   Accepts .iar (single integration) or .par (package)
#   Extracts integration info, connections, XSL mappings
# ---------------------------------------------------------------

from __future__ import annotations

import logging
import shutil
import zipfile
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Dict, List, Optional

import streamlit as st
from lxml import etree

from utils_bip import (
    safe_name,
    extract_ziplike,
    find_by_ext,
    find_datamodel_files,
    parse_datamodel_xdm,
    write_sql_otbi,
    zip_folder,
    safe_path_from_rel,
    unique_subdir,
    collect_bip_extras,
    write_security_report,
)
from utils_oic import extract_iar, extract_par

LOG_FORMAT = "[%(levelname)s] %(message)s"
logging.basicConfig(level=logging.INFO, format=LOG_FORMAT)
log = logging.getLogger("app")


# ══════════════════════════════════════════════════════════════════
# Theme & page config
# ══════════════════════════════════════════════════════════════════

st.set_page_config(
    page_title="Oracle Cloud Organizer",
    page_icon="☁️",
    layout="centered",
)

st.markdown("""
<style>
.oco-tag {
    display: inline-block;
    background: #e8f5e3;
    color: #2d6a2d;
    border: 1px solid #b2d9a0;
    border-radius: 99px;
    padding: 2px 12px;
    font-size: 0.75rem;
    font-weight: 500;
    margin: 2px;
}
</style>
""", unsafe_allow_html=True)


# ══════════════════════════════════════════════════════════════════
# Header
# ══════════════════════════════════════════════════════════════════

st.markdown("""
<div style="text-align:center; padding: 0.5rem 0 1rem 0;">
  <h1 style="margin-bottom:0.2rem;">☁️ Oracle Cloud Organizer</h1>
  <p style="color:#666; margin:0;">
    OTBI&nbsp;/&nbsp;BI Publisher &nbsp;·&nbsp; OIC Integrations
  </p>
</div>
""", unsafe_allow_html=True)


# ══════════════════════════════════════════════════════════════════
# Helpers
# ══════════════════════════════════════════════════════════════════

def ensure_dir(p: Path) -> Path:
    p.mkdir(parents=True, exist_ok=True)
    return p


def read_report_datamodel_url(xdo_file: Path) -> Optional[str]:
    try:
        with zipfile.ZipFile(xdo_file) as zf:
            names = zf.namelist()
            candidates = [n for n in names if n.lower().endswith("report.xdo") or n.lower().endswith("_report.xdo")]
            if not candidates:
                candidates = [n for n in names if n.lower().endswith(".xdo")]
            if not candidates:
                return None
            candidates.sort(key=lambda s: (s.count("/"), len(s)))
            with zf.open(candidates[0]) as f:
                data = f.read()
        parser = etree.XMLParser(remove_blank_text=True, recover=True)
        root = etree.fromstring(data, parser=parser)
        dm_nodes = root.xpath(".//*[local-name()='dataModel']/@url")
        return dm_nodes[0] if dm_nodes else None
    except Exception as e:
        log.warning(f"Failed to parse report.xdo in {xdo_file.name}: {e}")
        return None


def extract_templates_from_xdoz(xdo_file: Path, dest_dir: Path) -> List[Path]:
    created: List[Path] = []
    tpl_dir = ensure_dir(dest_dir / "report_templates")
    template_exts = (
        ".rtf", ".xsl", ".xlsx", ".xls", ".xpt", ".xltx", ".xlsm",
        ".pptx", ".etext", ".html", ".xhtml",
    )
    try:
        with zipfile.ZipFile(xdo_file) as zf:
            names = zf.namelist()
            for n in names:
                if n.endswith("/") or n.startswith("__MACOSX/"):
                    continue
                if any(n.lower().endswith(ext) for ext in template_exts):
                    out = tpl_dir / Path(n).name
                    base, suf = out.stem, out.suffix
                    i = 1
                    while out.exists():
                        out = tpl_dir / f"{base}_{i}{suf}"
                        i += 1
                    with zf.open(n) as f_in, open(out, "wb") as f_out:
                        shutil.copyfileobj(f_in, f_out)
                    created.append(out)

            candidates = [n for n in names if n.lower().endswith("report.xdo") or n.lower().endswith("_report.xdo")]
            if not candidates:
                candidates = [n for n in names if n.lower().endswith(".xdo")]
            if candidates:
                candidates.sort(key=lambda s: (s.count("/"), len(s)))
                with zf.open(candidates[0]) as f:
                    data = f.read()
                parser = etree.XMLParser(remove_blank_text=True, recover=True)
                root = etree.fromstring(data, parser=parser)
                refs = root.xpath(".//*[local-name()='templates']/*[local-name()='template']/@url")
                for ref in refs:
                    src = ref if ref in names else next(
                        (n for n in names if Path(n).name.lower() == Path(ref).name.lower()), None
                    )
                    if src:
                        out = tpl_dir / Path(src).name
                        base, suf = out.stem, out.suffix
                        i = 1
                        while out.exists():
                            out = tpl_dir / f"{base}_{i}{suf}"
                            i += 1
                        with zf.open(src) as f_in, open(out, "wb") as f_out:
                            shutil.copyfileobj(f_in, f_out)
                        if out not in created:
                            created.append(out)
    except Exception as e:
        log.warning(f"Failed to extract templates from {xdo_file.name}: {e}")
    return created


def walk_up_rel_paths(rel_path: Path):
    cur = rel_path
    while True:
        yield cur.as_posix()
        if cur == Path("."):
            break
        cur = cur.parent if cur.parent != cur else Path(".")



_OIC_TAG_LABELS: Dict[str, str] = {
    # app type
    "soap":                     "SOAP",
    "rest":                     "REST",
    "integration":              "Integration",
    "orchestration":            "Orchestration",
    "scheduled orchestration":  "Scheduled",
    "app driven orchestration": "App-Driven",
    "basic routing":            "Basic Routing",
    "publish":                  "Publish",
    "subscribe":                "Subscribe",
    "file transfer":            "File Transfer",
    "b2b":                      "B2B",
    "scheduled":                "Scheduled",
    # style
    "orchestration style":      "Orchestration",
    # misc OIC keys
    "active":                   "Active",
    "inactive":                 "Inactive",
    "configured":               "Configured",
}

def render_tags(tags_str: str) -> str:
    """Parse OIC smart tags like [app:soap style:scheduled orchestration] → readable pills."""
    import re as _re
    # Strip surrounding brackets if present
    raw = tags_str.strip().strip("[]")
    # Extract key:value tokens — value may contain spaces until next key: or end
    tokens: List[str] = []
    # Split on pattern like "word:" to get value segments
    parts = _re.split(r'(?<!\S)(\w[\w\s]*?):', raw)
    # Rebuild as key→value pairs
    i = 1
    while i < len(parts) - 1:
        value = parts[i + 1].strip()
        # trim value up to next potential key boundary
        value = _re.split(r'\s+(?=\w+:)', value)[0].strip()
        label = _OIC_TAG_LABELS.get(value.lower(), value.title())
        if label and label not in tokens:
            tokens.append(label)
        i += 2
    if not tokens:
        # fallback: plain comma/space split
        for t in _re.split(r'[,;\s]+', raw):
            t = t.strip().strip("[]")
            if t and ":" not in t:
                label = _OIC_TAG_LABELS.get(t.lower(), t.title())
                if label not in tokens:
                    tokens.append(label)
    return " ".join(f'<span class="oco-tag">{t}</span>' for t in tokens if t)


import re


# ══════════════════════════════════════════════════════════════════
# Tabs
# ══════════════════════════════════════════════════════════════════

tab_bip, tab_oic = st.tabs(["📊 OTBI / BI Publisher", "🔗 OIC / Integrations"])


# ──────────────────────────────────────────────────────────────────
# TAB 1 · OTBI / BI Publisher
# ──────────────────────────────────────────────────────────────────
with tab_bip:
    st.markdown('<div class="oco-header"><b>BI Publisher Export Organizer</b><br><small>Extrae SQL, templates y estructura de catálogo desde exports de OTBI.</small></div>', unsafe_allow_html=True)

    uploaded = st.file_uploader(
        "Sube un archivo .xdmz, .xdrz o .xdoz",
        type=["xdmz", "xdrz", "xdoz"],
        key="bip_upload",
    )
    col1, col2 = st.columns([1, 1])
    with col1:
        show_preview = st.checkbox("Preview SQL", value=True)
    with col2:
        limit_preview = st.number_input("Líneas por archivo", 5, 200, 25, step=5)

    if uploaded is not None:
        base_name = safe_name(Path(uploaded.name).stem)
        ext = Path(uploaded.name).suffix.lower()

        # Cache key: only reprocess if a different file is uploaded
        cache_key = f"bip_{uploaded.name}_{uploaded.size}"

        if cache_key not in st.session_state:
            progress = st.progress(0, text="Iniciando…")

            with TemporaryDirectory() as tmpdir:
                tmp = Path(tmpdir)
                src = ensure_dir(tmp / "__src")
                out_root = ensure_dir(tmp / f"{base_name}_OUT")
                created_paths: List[Path] = []

                progress.progress(10, text="Extrayendo…")
                try:
                    extract_ziplike(uploaded, src)
                except zipfile.BadZipFile:
                    progress.empty()
                    st.error("Archivo ZIP inválido o corrupto.")
                    st.stop()

                try:
                    # ── XDMZ ──────────────────────────────────────────
                    if ext == ".xdmz":
                        progress.progress(25, text="Buscando *_datamodel.xdm…")
                        dm_files = find_datamodel_files(src)
                        if not dm_files:
                            progress.empty()
                            st.error("No se encontró ningún *_datamodel.xdm dentro del .xdmz.")
                        else:
                            model_root = unique_subdir(out_root, base_name)
                            catalog_dir = ensure_dir(model_root / "Catalog")
                            (catalog_dir / uploaded.name).write_bytes(uploaded.getvalue())
                            total = max(len(dm_files), 1)
                            for i, dm in enumerate(dm_files, start=1):
                                pct = 25 + int(55 * (i / total))
                                progress.progress(min(pct, 80), text=f"Procesando {dm.name} ({i}/{len(dm_files)})…")
                                try:
                                    datasets, valuesets = parse_datamodel_xdm(dm)
                                except Exception as e:
                                    st.warning(f"Error al parsear {dm.name}: {e}")
                                    continue
                                created_paths += write_sql_otbi(model_root, datasets, valuesets)

                    # ── XDOZ ──────────────────────────────────────────
                    elif ext == ".xdoz":
                        progress.progress(25, text="Organizando reporte…")
                        report_root = unique_subdir(out_root, base_name)
                        catalog_dir = ensure_dir(report_root / "Catalog")
                        (catalog_dir / uploaded.name).write_bytes(uploaded.getvalue())
                        created_paths.append(catalog_dir / uploaded.name)
                        progress.progress(45, text="Extrayendo templates…")
                        temp_xdoz = src / uploaded.name
                        temp_xdoz.write_bytes(uploaded.getvalue())
                        created_paths += extract_templates_from_xdoz(temp_xdoz, report_root)

                    # ── XDRZ ──────────────────────────────────────────
                    elif ext == ".xdrz":
                        progress.progress(20, text="Escaneando contenedor…")
                        xdmz_list = find_by_ext(src, (".xdmz",))
                        xdoz_list = find_by_ext(src, (".xdoz",))
                        scoped_map: Dict[tuple, Path] = {}
                        global_map: Dict[str, Path] = {}

                        total_xdmz = max(len(xdmz_list), 1)
                        for i, xdmz_file in enumerate(xdmz_list, start=1):
                            pct = 20 + int(35 * (i / total_xdmz))
                            progress.progress(min(pct, 55), text=f"Modelo de datos: {xdmz_file.name}")
                            sub_tmp = ensure_dir(tmp / f"__xdmz_{xdmz_file.stem}")
                            with zipfile.ZipFile(xdmz_file) as zf:
                                zf.extractall(sub_tmp)
                            dm_files = find_datamodel_files(sub_tmp)
                            rel_parent = xdmz_file.relative_to(src).parent
                            otbi_root = ensure_dir(out_root / safe_path_from_rel(rel_parent))
                            model_root = unique_subdir(otbi_root, xdmz_file.stem)
                            catalog_dir = ensure_dir(model_root / "Catalog")
                            shutil.copy2(xdmz_file, catalog_dir / xdmz_file.name)
                            scoped_map[(rel_parent.as_posix(), xdmz_file.stem.lower())] = model_root
                            global_map[xdmz_file.stem.lower()] = model_root
                            for dm in dm_files:
                                try:
                                    datasets, valuesets = parse_datamodel_xdm(dm)
                                except Exception as e:
                                    st.warning(f"Error al parsear {dm.name}: {e}")
                                    continue
                                created_paths += write_sql_otbi(model_root, datasets, valuesets)

                        total_xdoz = max(len(xdoz_list), 1)
                        for j, xdoz_file in enumerate(xdoz_list, start=1):
                            pct = 55 + int(25 * (j / total_xdoz))
                            progress.progress(min(pct, 80), text=f"Reporte: {xdoz_file.name}")
                            rel_parent = xdoz_file.relative_to(src).parent
                            otbi_root = ensure_dir(out_root / safe_path_from_rel(rel_parent))
                            dm_url = read_report_datamodel_url(xdoz_file)
                            target_model_root: Optional[Path] = None
                            if dm_url:
                                dm_stem = Path(dm_url).stem.lower()
                                found = False
                                for scope in walk_up_rel_paths(rel_parent):
                                    key = (scope, dm_stem)
                                    if key in scoped_map:
                                        target_model_root = scoped_map[key]
                                        found = True
                                        break
                                if not found and dm_stem in global_map:
                                    target_model_root = global_map[dm_stem]
                            if target_model_root is None:
                                target_model_root = ensure_dir(otbi_root / "_Orphan")
                            catalog_dir = ensure_dir(target_model_root / "Catalog")
                            dest = catalog_dir / xdoz_file.name
                            i2 = 1
                            while dest.exists():
                                dest = catalog_dir / f"{xdoz_file.stem}_{i2}{xdoz_file.suffix}"
                                i2 += 1
                            shutil.copy2(xdoz_file, dest)
                            created_paths.append(dest)
                            created_paths += extract_templates_from_xdoz(xdoz_file, target_model_root)

                        if not xdmz_list and not xdoz_list:
                            st.warning("No se encontraron .xdmz ni .xdoz dentro del .xdrz.")
                    else:
                        progress.empty()
                        st.error("Tipo de archivo no soportado.")

                    # ── Catalog paths from ~metadata.meta ─────────
                    progress.progress(82, text="Leyendo metadata…")
                    catalog_paths, _ = collect_bip_extras(src)

                    # ── Pack & capture to session_state ───────────
                    if created_paths:
                        progress.progress(92, text="Empaquetando ZIP…")
                        zip_bytes = zip_folder(out_root)

                        # Read SQL content before tmpdir closes
                        sql_previews: Dict[str, List[str]] = {}
                        for p in sorted(created_paths):
                            if p.suffix.lower() == ".sql":
                                rel = p.relative_to(out_root).as_posix()
                                try:
                                    sql_previews[rel] = p.read_text(encoding="utf-8").splitlines()
                                except UnicodeDecodeError:
                                    sql_previews[rel] = p.read_text(encoding="latin-1").splitlines()

                        sql_count = sum(1 for p in created_paths if p.suffix.lower() == ".sql")
                        tpl_count = sum(1 for p in created_paths if p.suffix.lower() in (".rtf", ".xlsx", ".xsl", ".xlt", ".xlsm", ".pptx"))

                        st.session_state[cache_key] = {
                            "zip_bytes": zip_bytes,
                            "zip_name": f"{out_root.name}.zip",
                            "file_count": len(created_paths),
                            "sql_count": sql_count,
                            "tpl_count": tpl_count,
                            "catalog_paths": catalog_paths,
                            "sql_previews": sql_previews,
                            "ext": ext,
                            "base_name": base_name,
                        }
                        progress.empty()
                    else:
                        progress.empty()
                        st.warning("No se generó ningún output.")

                except Exception as e:
                    progress.empty()
                    st.error("Error inesperado.")
                    st.exception(e)

        # ── Render from cached result ──────────────────────────────
        result = st.session_state.get(cache_key)
        if result:
            st.success("✅ Archivo procesado — ZIP listo para descargar.")

            st.download_button(
                label="⬇️ Descargar ZIP",
                data=result["zip_bytes"],
                file_name=result["zip_name"],
                mime="application/zip",
                use_container_width=True,
            )

            with st.container(border=True):
                st.subheader("Resumen")
                m1, m2, m3 = st.columns(3)
                m1.metric("Archivos creados", result["file_count"])
                m2.metric("SQLs", result["sql_count"])
                m3.metric("Templates", result["tpl_count"])
                st.write(f"**Archivo:** `{uploaded.name}`  |  **Tipo:** `{result['ext']}`")
                st.write(f"**Carpeta raíz en ZIP:** `{result['zip_name']}`")

                if result["catalog_paths"]:
                    with st.expander("📂 Rutas originales del catálogo BIP"):
                        for _, path in sorted(result["catalog_paths"].items()):
                            st.markdown(f"- `{path}`")

            if show_preview and result["sql_previews"]:
                st.divider()
                st.subheader("Preview SQL")
                for rel, lines in list(result["sql_previews"].items())[:20]:
                    with st.expander(rel):
                        st.code("\n".join(lines[:int(limit_preview)]) or "-- (vacío)", language="sql")
            elif show_preview:
                st.caption("Sin archivos .sql para previsualizar.")
    else:
        with st.container(border=True):
            st.markdown("""
            **Formatos soportados:**
            - `.xdmz` — Data Model: extrae SQL de datasets y valueSets
            - `.xdoz` — Reporte: extrae templates (.rtf, .xlsx, .xsl, …)
            - `.xdrz` — Contenedor: procesa todos los .xdmz y .xdoz, mantiene estructura de carpetas
            """)


# ──────────────────────────────────────────────────────────────────
# TAB 2 · OIC / Integrations
# ──────────────────────────────────────────────────────────────────
with tab_oic:
    st.markdown('<div class="oco-header"><b>OIC Integration Organizer</b><br><small>Extrae integraciones, conexiones y mapeos XSL desde exports de Oracle Integration Cloud.</small></div>', unsafe_allow_html=True)

    oic_uploaded = st.file_uploader(
        "Sube un archivo .iar (integración) o .par (paquete)",
        type=["iar", "par"],
        key="oic_upload",
    )

    if oic_uploaded is not None:
        oic_ext = Path(oic_uploaded.name).suffix.lower()
        oic_base = safe_name(Path(oic_uploaded.name).stem)

        # Cache key: only reprocess if a different file is uploaded
        oic_cache_key = f"oic_{oic_uploaded.name}_{oic_uploaded.size}"

        if oic_cache_key not in st.session_state:
            oic_progress = st.progress(0, text="Iniciando…")

            with TemporaryDirectory() as tmpdir:
                tmp = Path(tmpdir)
                out_root = ensure_dir(tmp / f"{oic_base}_OUT")
                created_paths: List[Path] = []
                pkg_meta: Dict = {}
                integrations_meta: List[Dict] = []

                try:
                    oic_progress.progress(20, text="Leyendo archivo…")
                    raw_bytes = oic_uploaded.getvalue()

                    if oic_ext == ".iar":
                        oic_progress.progress(40, text="Extrayendo integración…")
                        created_paths, pkg_meta = extract_iar(raw_bytes, out_root)

                    elif oic_ext == ".par":
                        oic_progress.progress(30, text="Escaneando paquete…")
                        created_paths, pkg_meta = extract_par(raw_bytes, out_root)

                    oic_progress.progress(90, text="Empaquetando…")
                    zip_bytes = zip_folder(out_root)

                    # Read file contents before tmpdir closes
                    conn_data: Dict[str, str] = {}
                    for p in created_paths:
                        if p.parent.name == "connections" and p.suffix == ".txt":
                            conn_data[p.stem] = p.read_text(encoding="utf-8")

                    schema_data: Dict[str, List[str]] = pkg_meta.get("_xsd_elements", {})

                    script_data: Dict[str, tuple] = {}
                    for p in created_paths:
                        if p.parent.name == "libraries":
                            try:
                                script_data[p.name] = (p.read_text(encoding="utf-8"), p.suffix)
                            except Exception:
                                pass

                    st.session_state[oic_cache_key] = {
                        "zip_bytes":      zip_bytes,
                        "zip_name":       f"{out_root.name}.zip",
                        "conn_count":     len(conn_data),
                        "schema_count":   len(schema_data),
                        "dvms":           pkg_meta.get("_dvms", []),
                        "lookup_usages":  pkg_meta.get("_lookup_usages", []),
                        "action_schemas": pkg_meta.get("_action_schemas", []),
                        "lib_usages":     pkg_meta.get("_lib_usages", []),
                        "lib_functions":  pkg_meta.get("_lib_functions", {}),
                        "manifest":          pkg_meta.get("_manifest", []),
                        "schema_rows_meta":  pkg_meta.get("_schema_rows", []),
                        "flow_mermaid":      pkg_meta.get("_flow_mermaid", ""),
                        "flow_steps":        pkg_meta.get("_flow_steps", []),
                        "flows":             pkg_meta.get("_flows", {}),
                        "flows_steps":       pkg_meta.get("_flows_steps", {}),
                        "conn_data":         conn_data,
                        "schema_data":       schema_data,
                        "script_data":    script_data,
                        "pkg_name":       pkg_meta.get("name"),
                        "pkg_tags":       pkg_meta.get("smart_tags"),
                        "oic_ext":        oic_ext,
                    }
                    oic_progress.empty()

                except Exception as e:
                    oic_progress.empty()
                    st.error("Error inesperado.")
                    st.exception(e)

        # ── Render from cached result ──────────────────────────────
        oic_result = st.session_state.get(oic_cache_key)
        if oic_result:
            import pandas as pd

            st.success("✅ Archivo procesado.")

            st.download_button(
                label="⬇️ Descargar ZIP",
                data=oic_result["zip_bytes"],
                file_name=oic_result["zip_name"],
                mime="application/zip",
                use_container_width=True,
            )

            # ── Diagnostic: show manifest if nothing useful found ──
            manifest = oic_result.get("manifest", [])
            nothing_found = (
                not oic_result["conn_count"]
                and not oic_result["schema_count"]
                and not oic_result["dvms"]
                and not oic_result["script_data"]
            )
            if nothing_found:
                st.warning("No se encontraron conexiones, schemas, lookups ni librerías.")
                from collections import defaultdict
                with st.expander("🔍 Estructura del .iar — para depuración", expanded=True):
                    if manifest:
                        st.caption(f"{len(manifest)} archivos dentro del ZIP")
                        by_folder: Dict[str, List[str]] = defaultdict(list)
                        for f in sorted(manifest):
                            parts = f.split("/")
                            folder = "/".join(parts[:-1]) or "(raíz)"
                            by_folder[folder].append(parts[-1])
                        for folder, files in sorted(by_folder.items()):
                            st.markdown(f"**`{folder}/`**")
                            for fn in files:
                                st.markdown(f"&nbsp;&nbsp;&nbsp;&nbsp;`{fn}`")
                    else:
                        st.error("El manifiesto está vacío — posiblemente hubo un error leyendo el ZIP. Intenta de nuevo.")

            with st.container(border=True):
                st.subheader("Resumen")
                m1, m2, m3, m4 = st.columns(4)
                m1.metric("Conexiones", oic_result["conn_count"])
                m2.metric("Schemas", oic_result["schema_count"])
                m3.metric("Lookups (DVMs)", len(oic_result["dvms"]))
                m4.metric("Librerías", len(oic_result["script_data"]))
                if oic_result["oic_ext"] == ".par" and oic_result["pkg_name"]:
                    st.write(f"**Paquete:** `{oic_result['pkg_name']}`")
                    if oic_result["pkg_tags"]:
                        st.markdown(render_tags(oic_result["pkg_tags"]), unsafe_allow_html=True)

            # ── Connections ───────────────────────────────────────
            if oic_result["conn_data"]:
                st.divider()
                st.subheader("🔌 Conexiones")
                for stem, content in sorted(oic_result["conn_data"].items()):
                    with st.expander(stem):
                        st.code(content, language=None)

            # ── Schemas (solo subidos por usuario) ───────────────
            if oic_result["schema_data"]:
                st.divider()
                st.subheader("📋 Schemas")

                # Build metadata map: {Schema File → row}
                meta_by_file = {r["Schema File"]: r for r in oic_result.get("schema_rows_meta", [])}

                schema_rows = []
                for fname, elems in sorted(oic_result["schema_data"].items()):
                    meta = meta_by_file.get(fname, {})
                    schema_rows.append({
                        "Archivo":   fname,
                        "Formato":   meta.get("Formato", Path(fname).suffix.upper().lstrip(".")),
                        "Elementos": ", ".join(elems) if elems else "—",
                    })
                st.dataframe(
                    pd.DataFrame(schema_rows).style.set_properties(**{"text-align": "left"}),
                    hide_index=True,
                    use_container_width=True,
                    height=min(36 + len(schema_rows) * 35, 600),
                )

            # ── Lookups (DVMs) ────────────────────────────────────
            if oic_result["dvms"]:
                st.divider()
                st.subheader("🗂 Lookups (DVMs)")

                lookup_usages = oic_result.get("lookup_usages", [])
                # Build usage index: dvm_name → {key_value → [usages]}
                usage_index: Dict[str, Dict[str, List[Dict]]] = {}
                for u in lookup_usages:
                    usage_index.setdefault(u["dvm_name"], {}).setdefault(u.get("lookup_key", ""), []).append(u)

                for dvm in oic_result["dvms"]:
                    dvm_name = dvm.get("name", "—")
                    cols = dvm.get("columns", [])
                    rows = dvm.get("rows", [])
                    dvm_usages = usage_index.get(dvm_name, {})
                    used_count = sum(len(v) for v in dvm_usages.values())

                    label = f"**{dvm_name}** — {len(rows)} valores"
                    if used_count:
                        label += f" · {used_count} uso{'s' if used_count != 1 else ''} en integraciones"

                    with st.expander(label):
                        if not cols or not rows:
                            st.caption("Sin datos.")
                            continue

                        # Determine which column is the "key" (first col) and which is "value" (second)
                        key_col  = cols[0] if len(cols) > 0 else "Key"
                        val_col  = cols[1] if len(cols) > 1 else None
                        rest_cols = cols[2:] if len(cols) > 2 else []

                        report_rows = []
                        for row in rows:
                            row_dict = dict(zip(cols, row))
                            key_val = row_dict.get(key_col, "")
                            # Find usages that reference this key value (in any source column)
                            matched: List[Dict] = []
                            for src_key, ulist in dvm_usages.items():
                                if src_key == key_val or any(v == key_val for v in row_dict.values()):
                                    matched.extend(ulist)
                            # Remove duplicates by (integration, action)
                            seen_ua: set = set()
                            deduped_matches: List[Dict] = []
                            for m in matched:
                                ua = (m.get("integration", ""), m.get("action", ""))
                                if ua not in seen_ua:
                                    seen_ua.add(ua)
                                    deduped_matches.append(m)

                            used_in = "; ".join(
                                f"{m['integration']} › {m['action']}" if m.get("action") else m.get("integration", "")
                                for m in deduped_matches
                            ) or "—"

                            entry: Dict[str, str] = {key_col: key_val}
                            if val_col:
                                entry[val_col] = row_dict.get(val_col, "")
                            for rc in rest_cols:
                                entry[rc] = row_dict.get(rc, "")
                            entry["Usado en"] = used_in
                            report_rows.append(entry)

                        display_cols = [key_col] + ([val_col] if val_col else []) + rest_cols + ["Usado en"]
                        df_lookup = pd.DataFrame(report_rows, columns=display_cols)
                        row_h = 35
                        st.dataframe(
                            df_lookup.style.set_properties(**{"text-align": "left"}),
                            use_container_width=True,
                            hide_index=True,
                            height=min(36 + len(report_rows) * row_h, 800),
                        )

                        if not dvm_usages:
                            st.caption("ℹ️ No se detectaron referencias a este lookup en los XSL del paquete.")

            # ── Libraries ─────────────────────────────────────────
            if oic_result["script_data"]:
                st.divider()
                st.subheader("📦 Librerías")

                lib_functions = oic_result.get("lib_functions", {})
                lib_usages    = oic_result.get("lib_usages", [])

                # Usage index: {lib_file: {func: [usages]}}
                lib_usage_idx: Dict[str, Dict[str, List[Dict]]] = {}
                for u in lib_usages:
                    lib_usage_idx.setdefault(u["library"], {}).setdefault(u["func_name"], []).append(u)

                for fname, (content, suffix) in sorted(oic_result["script_data"].items()):
                    funcs = lib_functions.get(fname, [])
                    usages_for_lib = lib_usage_idx.get(fname, {})
                    used_count = sum(len(v) for v in usages_for_lib.values())
                    label = fname
                    if funcs:
                        label += f"  —  {len(funcs)} función{'es' if len(funcs)!=1 else ''}"
                    if used_count:
                        label += f"  ·  {used_count} llamada{'s' if used_count!=1 else ''} detectada{'s' if used_count!=1 else ''}"

                    with st.expander(label):
                        if funcs:
                            st.markdown("**Funciones declaradas:**")
                            # Build report table: function → used in
                            func_rows = []
                            for fn in funcs:
                                calls = usages_for_lib.get(fn, [])
                                used_in = "; ".join(
                                    f"{c.get('integration','')} › {c.get('action','')}" if c.get('action')
                                    else c.get('integration','')
                                    for c in calls
                                ) or "—"
                                func_rows.append({"Función": fn, "Usado en (Integración › Acción)": used_in})
                            st.dataframe(
                                pd.DataFrame(func_rows).style.set_properties(**{"text-align": "left"}),
                                hide_index=True,
                                use_container_width=True,
                                height=min(36 + len(func_rows) * 35, 400),
                            )
                        if suffix == ".js":
                            st.markdown("**Código fuente:**")
                            st.code(content, language="javascript")
                        elif suffix == ".xml":
                            st.caption("Librería compilada (JAR) — sin código fuente disponible. Metadata:")
    else:
        with st.container(border=True):
            st.markdown("""
            **Formatos soportados:**
            - `.iar` — Integración individual: extrae `integration_info.txt`, conexiones y mapeos XSL
            - `.par` — Paquete OIC: contiene múltiples `.iar`, procesa cada uno en su propia carpeta
            """)
