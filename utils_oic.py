# utils_oic.py
# ---------------------------------------------------------------
# Utilities for OIC (Oracle Integration Cloud) extraction.
# Handles:
#   .iar  — single integration archive
#   .par  — package of multiple .iar files
#
# Output per .iar:
#   <code>/
#     integration_info.txt
#     connections/<CONN_CODE>.txt
#     mappings/*.xsl
# ---------------------------------------------------------------

from __future__ import annotations

import html
import io
import re
import zipfile
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from lxml import etree


# ---------- helpers ----------

def _safe_name(name: str) -> str:
    name = (name or "").strip()
    name = re.sub(r"[^\w\-.]+", "_", name, flags=re.UNICODE)
    name = re.sub(r"_+", "_", name)
    return name.strip("._") or "unnamed"


def _parse_properties(content: str) -> Dict[str, str]:
    """Parse Java .properties format (key=value, # comments, backslash escapes)."""
    result: Dict[str, str] = {}
    for line in content.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if "=" in line:
            key, _, value = line.partition("=")
            value = (
                value.replace("\\=", "=")
                     .replace("\\:", ":")
                     .replace("\\\\", "\\")
                     .replace("\\,", ",")
            )
            result[key.strip()] = value.strip()
    return result


def _parse_appinstance(content: bytes) -> Dict[str, str]:
    """Extract key fields from an OIC appinstance XML (tries multiple tag patterns)."""
    info: Dict[str, str] = {
        "instanceCode": "", "displayName": "", "adapterType": "",
        "securityPolicy": "", "status": "", "connectionUrl": "",
    }
    try:
        root = etree.fromstring(content, etree.XMLParser(recover=True))

        def first(*tags: str) -> str:
            for tag in tags:
                # try with and without namespace
                el = root.find(f".//{tag}")
                if el is None:
                    # strip namespace and retry
                    el = next(
                        (e for e in root.iter() if e.tag.split("}")[-1] == tag),
                        None,
                    )
                if el is not None and el.text:
                    return el.text.strip()
            return ""

        info["instanceCode"] = first("instanceCode", "code", "identifier")
        info["displayName"]  = first("displayName", "name", "description")
        info["adapterType"]  = first("applicationTypeRef", "adapterType", "type", "adapterId")
        info["securityPolicy"] = first("securityPolicy", "securityType")
        info["status"]       = first("status", "state")

        # Connection properties (key/value pairs)
        url_keys = {"connectionUrl", "EndpointURI", "endpointURI", "wsdlUrl",
                    "WSDL_URL", "ServiceName", "Host", "host", "Port", "port",
                    "BaseURL", "baseUrl", "interfaceURL"}
        for prop in root.iter():
            tag = prop.tag.split("}")[-1]
            if tag in ("connectionProperty", "property", "endpointProperty"):
                n_el = next((c for c in prop if c.tag.split("}")[-1] in ("name", "key")), None)
                v_el = next((c for c in prop if c.tag.split("}")[-1] in ("value", "val")), None)
                if n_el is not None and v_el is not None and n_el.text in url_keys:
                    if not info["connectionUrl"] and v_el.text:
                        info["connectionUrl"] = v_el.text.strip()
            # Also pick up direct URL attributes
            if tag in url_keys and prop.text:
                if not info["connectionUrl"]:
                    info["connectionUrl"] = prop.text.strip()

    except Exception:
        pass
    return info


def _integ_name_from_stem(stem: str) -> str:
    """
    Parse integration code from IAR filename stem.
    Pattern: icspackage_<CODE>_<VER>_<UUID>
    """
    clean = re.sub(r"^icspackage_", "", stem)
    clean = re.sub(
        r"_[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
        "", clean, flags=re.IGNORECASE,
    )
    clean = re.sub(r"_\d{2}\.\d{2}\.\d{4}$", "", clean)
    return clean


# ---------- DVM parsing ----------

def parse_dvm(dvm_bytes: bytes) -> Dict:
    """
    Parse an OIC .dvm (Domain Value Map) file.
    Returns {name, columns: [str], rows: [[str]]}.
    """
    result: Dict = {"name": "", "columns": [], "rows": []}
    try:
        root = etree.fromstring(dvm_bytes, etree.XMLParser(recover=True))
        ns = root.nsmap.get(None, "")
        pfx = f"{{{ns}}}" if ns else ""
        result["name"] = root.get("name", "")
        result["columns"] = [c.get("name", "") for c in root.findall(f".//{pfx}column")]
        for row in root.findall(f".//{pfx}row"):
            cells = [c.text or "" for c in row.findall(f"{pfx}cell")]
            result["rows"].append(cells)
    except Exception:
        pass
    return result


def dvm_to_text(dvm: Dict) -> str:
    """Format a parsed DVM dict as human-readable text."""
    lines = [f"DVM: {dvm['name']}", "=" * 60]
    cols = dvm.get("columns", [])
    if cols:
        header = "  |  ".join(f"{c:<35}" for c in cols)
        lines += [header, "-" * len(header)]
        for row in dvm.get("rows", []):
            lines.append("  |  ".join(f"{(v or ''):<35}" for v in row))
    return "\n".join(lines) + "\n"


# ---------- XSL lookup scanning ----------

# ── OIC system schema/WSDL filenames — excluded from user schema reporting ──
_SYSTEM_SCHEMA_NAMES: frozenset = frozenset({
    "ICSFault.xsd", "ICSSchedule_1.xsd", "ICSIntegrationMetadata.xsd",
    "BpelContext.xsd", "BpelPull.xsd", "Worker.xsd", "FileARecovery.xsd",
    "ICSBPCommonPullInterface.wsdl", "ICSBPStandardInterface.wsdl",
    "ScheduleElement.wsdl", "FileARecovery.wsdl", "generated.wsdl",
    "RuntimeFault.wsdl",
})


def parse_wsdl_schema_elements(wsdl_bytes: bytes) -> List[str]:
    """Extract top-level element names from inline XSD schemas inside a WSDL."""
    elements: List[str] = []
    try:
        root = etree.fromstring(wsdl_bytes, etree.XMLParser(recover=True))
        xsd_ns = "http://www.w3.org/2001/XMLSchema"
        for schema_el in root.iter(f"{{{xsd_ns}}}schema"):
            for child in schema_el:
                if child.tag == f"{{{xsd_ns}}}element":
                    name = child.get("name", "")
                    if name:
                        elements.append(name)
    except Exception:
        pass
    return list(dict.fromkeys(elements))[:20]


def parse_apilibrary_xml(xml_bytes: bytes) -> Dict:
    """
    Parse an OIC apilibrary metadata XML.
    Returns {name, code, impl_type, functions: [str]}.
    """
    result: Dict = {"name": "", "code": "", "impl_type": "", "functions": []}
    try:
        root = etree.fromstring(xml_bytes, etree.XMLParser(recover=True))

        def _tag(el) -> str:
            return el.tag.split("}")[-1]

        for el in root.iter():
            t = _tag(el)
            if t == "name" and not result["name"] and el.text:
                result["name"] = el.text.strip()
            elif t == "code" and not result["code"] and el.text:
                result["code"] = el.text.strip()
            elif t == "implementationType" and el.text:
                result["impl_type"] = el.text.strip()

        # Extract function names from <api> elements
        seen: set = set()
        for api_el in root.iter():
            if _tag(api_el) == "api":
                for child in api_el:
                    if _tag(child) == "name" and child.text:
                        fn = child.text.strip()
                        if fn and fn not in seen:
                            seen.add(fn)
                            result["functions"].append(fn)
    except Exception:
        pass
    return result


# ── Flow diagram generation ────────────────────────────────────────────

# Processor type → (emoji, human label, mermaid style class)
_FLOW_TYPE_MAP: Dict[str, tuple] = {
    "scheduleReceive":    ("⏰", "Schedule Trigger",  "trigger"),
    "restTrigger":        ("🌐", "REST Trigger",       "trigger"),
    "soapTrigger":        ("🔌", "SOAP Trigger",       "trigger"),
    "applicationTrigger": ("📥", "App Trigger",        "trigger"),
    "stageFile":          ("📁", "Stage File",         "action"),
    "invoke":             ("📡", "Invoke",             "action"),
    "endpointAdapter":    ("🔌", "Adapter",            "action"),
    "mapper":             ("🔄", "Mapper",             "map"),
    "conditional":        ("🔀", "If / Condition",     "cond"),
    "assign":             ("📝", "Assign",             "action"),
    "forEach":            ("🔁", "For Each",           "action"),
    "while":              ("🔁", "While Loop",         "action"),
    "scope":              ("📦", "Scope",              "action"),
    "faultReturn":        ("⚠️", "Fault Return",      "fault"),
    "globalFault":        ("⚠️", "Global Fault",      "fault"),
    "stop":               ("⬛", "Stop",               "stop"),
    # internal — skip from diagram
    "integrationMetadata": None,
    "messageTracker":      None,
}


def parse_flow_from_project_xml(xml_bytes: bytes) -> List[Dict]:
    """
    Parse the OIC project.xml orchestration flow.
    Returns list of steps in execution order:
      {id, type, style_class, emoji, label, name, operation, schema, adapter}
    Internal nodes (messageTracker, integrationMetadata) are excluded.
    """
    steps: List[Dict] = []
    try:
        root = etree.fromstring(xml_bytes, etree.XMLParser(recover=True))

        def _tag(el) -> str:
            return el.tag.split("}")[-1]

        # Build processor index: {processor_name -> {type, processorName, operation, schema, adapter}}
        proc_idx: Dict[str, Dict] = {}
        for el in root.iter():
            if _tag(el) == "processor":
                p_name = el.get("name", "")
                info: Dict = {"type": "", "processorName": "", "operation": "", "schema": "", "adapter": ""}
                for child in el.iter():
                    ct = _tag(child)
                    if ct == "type" and not info["type"]:
                        info["type"] = (child.text or "").strip()
                    elif ct == "processorName" and not info["processorName"]:
                        info["processorName"] = (child.text or "").strip()
                    elif ct == "property":
                        if child.get("name") == "operation":
                            info["operation"] = child.get("value", "")
                    elif ct == "resource":
                        loc = child.get("location", "")
                        if loc.endswith(".wsdl") and not info["schema"]:
                            info["schema"] = Path(loc).stem
                        elif loc.endswith(".jca") and not info["adapter"]:
                            try:
                                with open(loc):  # won't work at parse time; parse inline
                                    pass
                            except Exception:
                                pass
                if p_name:
                    proc_idx[p_name] = info

        # Parse orchestration section for flow order
        for orch in root.iter():
            if _tag(orch) == "orchestration":
                for step in orch:
                    step_type = _tag(step)
                    step_id   = step.get("id", step_type)
                    ref_uri   = step.get("refUri", "")

                    type_info = _FLOW_TYPE_MAP.get(step_type)
                    if type_info is None:
                        if step_type in _FLOW_TYPE_MAP:  # explicitly None → skip
                            continue
                        # Unknown type → show generically
                        emoji, label, style = "⚙️", step_type, "action"
                    else:
                        emoji, label, style = type_info

                    proc = proc_idx.get(ref_uri, {})
                    # For trigger/stop types, don't show internal processor ref as name
                    _no_name_types = {"scheduleReceive", "restTrigger", "soapTrigger",
                                      "applicationTrigger", "stop", "integrationMetadata"}
                    raw_proc_label = proc.get("processorName") or proc.get("schema") or ""
                    proc_label = "" if step_type in _no_name_types else (raw_proc_label or ref_uri)
                    operation  = proc.get("operation", "") if step_type not in _no_name_types else ""

                    steps.append({
                        "id":          step_id,
                        "type":        step_type,
                        "style_class": style,
                        "emoji":       emoji,
                        "label":       label,
                        "name":        proc_label,
                        "operation":   operation,
                    })
                break  # only one orchestration block
    except Exception:
        pass
    return steps


def build_mermaid_flow(steps: List[Dict], integration_name: str) -> str:
    """Generate a Mermaid flowchart string from parsed flow steps."""
    if not steps:
        return ""

    lines = ["flowchart LR"]

    # Style classes
    lines += [
        "    classDef trigger fill:#FFF3CD,stroke:#FFC107,color:#333,font-weight:bold",
        "    classDef action  fill:#D1ECF1,stroke:#17A2B8,color:#333",
        "    classDef map     fill:#D4EDDA,stroke:#28A745,color:#333",
        "    classDef cond    fill:#F8D7DA,stroke:#DC3545,color:#333",
        "    classDef fault   fill:#F8D7DA,stroke:#DC3545,color:#333",
        "    classDef stop    fill:#343A40,stroke:#000,color:#FFF",
    ]

    node_ids = []
    for s in steps:
        node_id = re.sub(r"[^a-zA-Z0-9_]", "_", s["id"])
        node_ids.append(node_id)

        # Build node label
        top_line = f"{s['emoji']} {s['label']}"
        sub_line = s["name"] if s["name"] and s["name"] != s["label"] else ""
        if s.get("operation"):
            sub_line += f" [{s['operation']}]" if sub_line else s["operation"]

        if sub_line:
            label_text = f"{top_line}<br/>{sub_line}"
        else:
            label_text = top_line

        if s["type"] == "stop":
            lines.append(f'    {node_id}(["{label_text}"]):::{s["style_class"]}')
        elif s["type"] in ("scheduleReceive", "restTrigger", "soapTrigger", "applicationTrigger"):
            lines.append(f'    {node_id}(["{label_text}"]):::{s["style_class"]}')
        elif s["type"] == "conditional":
            lines.append(f'    {node_id}{{"{label_text}"}}:::{s["style_class"]}')
        else:
            lines.append(f'    {node_id}["{label_text}"]:::{s["style_class"]}')

    # Linear connections (for now — branches need more parsing)
    for i in range(len(node_ids) - 1):
        lines.append(f"    {node_ids[i]} --> {node_ids[i+1]}")

    return "\n".join(lines)


_DVM_PATTERN = re.compile(
    r'dvm:lookupValue\s*\(\s*'
    r'(?:&quot;|\'|")'   r'([^"\'&]+)'  r'(?:&quot;|\'|")'   # arg1: DVM name
    r'\s*,\s*'
    r'(?:&quot;|\'|")'   r'([^"\'&]*)'  r'(?:&quot;|\'|")'   # arg2: source column
    r'\s*,\s*'
    r'(?:&quot;|\'|")?'  r'([^"\'&,)]*)'  r'(?:&quot;|\'|")?'  # arg3: lookup key (may be var)
    r'\s*,\s*'
    r'(?:&quot;|\'|")'   r'([^"\'&]*)'  r'(?:&quot;|\'|")',    # arg4: target column
    re.DOTALL,
)


def scan_xsl_for_lookups(xsl_text: str, xsl_path: str = "") -> List[Dict[str, str]]:
    """
    Scan an XSL file for dvm:lookupValue calls.
    Also extracts the target action from oracle-xsl-mapper:mapTargets.
    Returns list of {dvm_name, source_col, lookup_key, target_col, action}.
    """
    # Decode HTML entities so &quot; → "
    decoded = html.unescape(xsl_text)

    results: List[Dict[str, str]] = []
    for m in _DVM_PATTERN.finditer(decoded):
        results.append({
            "dvm_name":   m.group(1).strip(),
            "source_col": m.group(2).strip(),
            "lookup_key": m.group(3).strip(),
            "target_col": m.group(4).strip(),
            "action":     "",
        })

    if not results:
        return results

    # Try to identify the "action" from mapTargets schema hint in the XSL
    target_wsdl = re.search(
        r'<[^>]*mapTarget[^>]*>.*?location="([^"]+\.wsdl)"', xsl_text, re.DOTALL
    )
    if not target_wsdl:
        target_wsdl = re.search(r'location="([^"]+_REQUEST\.wsdl)"', xsl_text)

    action_label = ""
    if target_wsdl:
        wsdl_fname = Path(target_wsdl.group(1)).stem  # e.g. "getDocumentBI_REQUEST"
        action_label = wsdl_fname.replace("_REQUEST", "").replace("_", " ").strip()
    elif xsl_path:
        # Fallback: use processor_N as hint
        m2 = re.search(r"processor_(\d+)", xsl_path)
        if m2:
            action_label = f"processor_{m2.group(1)}"

    for r in results:
        r["action"] = action_label

    return results


# ---------- project.xml / library parsing ----------

def parse_project_xml(content: bytes) -> List[Dict]:
    """
    Parse OIC project.xml → list of actions with their schema + library refs.
    Returns [{name, type, schemas:[filename], xsl_file}]
    """
    actions: List[Dict] = []
    try:
        root = etree.fromstring(content, etree.XMLParser(recover=True))
        _schema_exts = (".xsd", ".xml", ".json", ".xq")

        def _tag(el) -> str:
            return el.tag.split("}")[-1].lower()

        def _schema_refs(el) -> List[str]:
            refs: List[str] = []
            for child in el.iter():
                for attr in child.attrib.values():
                    if any(attr.lower().endswith(e) for e in _schema_exts):
                        refs.append(attr.split("/")[-1])  # basename only
                if _tag(child) in ("schemafile", "schema", "xmlschema", "jsonschema",
                                   "requestschema", "responseschema") and child.text:
                    refs.append(child.text.strip().split("/")[-1])
            return list(dict.fromkeys(refs))

        def _xsl_ref(el) -> str:
            for child in el.iter():
                for attr in child.attrib.values():
                    if attr.lower().endswith(".xsl"):
                        return attr.split("/")[-1]
            return ""

        for el in root.iter():
            t = _tag(el)
            if t in ("invoke", "trigger", "action", "operation", "invoker",
                     "request", "response", "stage"):
                name = (el.get("name") or el.get("identifier") or
                        el.get("operationName") or "").strip()
                if not name:
                    continue
                a_type = (el.get("type") or el.get("adapterType") or
                          el.get("connectionType") or t).strip()
                schemas = _schema_refs(el)
                xsl = _xsl_ref(el)
                if schemas or xsl:
                    actions.append({
                        "name":    name,
                        "type":    a_type,
                        "schemas": schemas,
                        "xsl":     xsl,
                    })
    except Exception:
        pass
    return actions


def parse_js_functions(js_text: str) -> List[str]:
    """Extract declared function names from a JavaScript source."""
    funcs: List[str] = []
    # function foo(
    for m in re.finditer(r'\bfunction\s+(\w+)\s*\(', js_text):
        funcs.append(m.group(1))
    # var/const/let foo = function(  or  foo = (args) =>
    for m in re.finditer(r'\b(?:var|const|let)\s+(\w+)\s*=\s*(?:function\s*\(|(?:\([^)]*\)|\w+)\s*=>)', js_text):
        funcs.append(m.group(1))
    return list(dict.fromkeys(funcs))


def scan_xsl_for_library_calls(
    xsl_text: str,
    known_funcs: Dict[str, str],   # {func_name: library_filename}
    xsl_path: str = "",
) -> List[Dict[str, str]]:
    """
    Detect calls to known JS library functions inside an XSL.
    Returns [{func_name, library, action}] (action derived from XSL path).
    """
    import html as _html
    decoded = _html.unescape(xsl_text)
    results: List[Dict[str, str]] = []
    seen: set = set()
    # Derive action name from XSL filename (e.g. "processor_1_request.xsl" → "processor_1")
    xsl_stem = Path(xsl_path).stem if xsl_path else ""
    action = re.sub(r'_(request|response|REQ|RESP)$', '', xsl_stem, flags=re.IGNORECASE)

    for func_name, lib_file in known_funcs.items():
        if re.search(rf'\b{re.escape(func_name)}\s*\(', decoded):
            key = (func_name, lib_file)
            if key not in seen:
                seen.add(key)
                results.append({"func_name": func_name, "library": lib_file, "action": action})
    return results


# ---------- WSDL / JCA / XSD parsing ----------

def parse_wsdl(wsdl_bytes: bytes) -> Dict:
    """Extract operations and service info from a WSDL."""
    result: Dict = {"service_name": "", "target_namespace": "", "operations": []}
    try:
        root = etree.fromstring(wsdl_bytes, etree.XMLParser(recover=True))
        wsdl_ns = "http://schemas.xmlsoap.org/wsdl/"
        result["target_namespace"] = root.get("targetNamespace", "")
        result["service_name"] = root.get("name", "")
        for pt in root.findall(f"{{{wsdl_ns}}}portType"):
            for op in pt.findall(f"{{{wsdl_ns}}}operation"):
                op_info: Dict[str, str] = {"name": op.get("name", "")}
                inp = op.find(f"{{{wsdl_ns}}}input")
                out = op.find(f"{{{wsdl_ns}}}output")
                if inp is not None:
                    op_info["input"] = inp.get("message", "").split(":")[-1]
                if out is not None:
                    op_info["output"] = out.get("message", "").split(":")[-1]
                if op_info["name"]:
                    result["operations"].append(op_info)
        # Fallback: direct operation elements (SOAP 1.2 style)
        if not result["operations"]:
            for op in root.findall(f".//{{{wsdl_ns}}}operation"):
                name = op.get("name", "")
                if name:
                    result["operations"].append({"name": name})
    except Exception:
        pass
    return result


def parse_jca(jca_bytes: bytes) -> Dict:
    """Extract adapter type, operation and port from a JCA file."""
    result: Dict = {"adapter": "", "operation": "", "port_type": "", "location": ""}
    try:
        root = etree.fromstring(jca_bytes, etree.XMLParser(recover=True))
        ns = "http://platform.integration.oracle/blocks/adapter/fw/metadata"
        # adapter from root attribute first
        result["adapter"] = root.get("adapter", "")
        cf = root.find(f"{{{ns}}}connection-factory") or root.find(".//connection-factory")
        if cf is not None:
            result["adapter"] = result["adapter"] or cf.get("adapterRef", "") or cf.get("UIinclude", "").split("/")[0]
            result["location"] = cf.get("location", "")
        ei = root.find(f"{{{ns}}}endpoint-interaction") or root.find(".//endpoint-interaction")
        if ei is not None:
            result["operation"] = ei.get("operation", "") or ei.get("portTypeInteraction", "")
            result["port_type"] = ei.get("portType", "") or ei.get("portTypeInteraction", "")
    except Exception:
        pass
    return result


def parse_xsd_elements(xsd_bytes: bytes) -> List[str]:
    """Extract top-level element names from an XSD schema."""
    elements: List[str] = []
    try:
        root = etree.fromstring(xsd_bytes, etree.XMLParser(recover=True))
        xsd_ns = "http://www.w3.org/2001/XMLSchema"
        for el in root.findall(f"{{{xsd_ns}}}element"):
            name = el.get("name", "")
            if name:
                elements.append(name)
        if not elements:
            for el in root.findall(".//element"):
                name = el.get("name", "")
                if name:
                    elements.append(name)
    except Exception:
        pass
    return elements[:20]  # cap at 20 to avoid huge lists


# ---------- CSV writer ----------

import csv as _csv

def _write_csv(path: Path, rows: List[Dict], fieldnames: List[str]) -> None:
    with open(path, "w", newline="", encoding="utf-8-sig") as f:
        w = _csv.DictWriter(f, fieldnames=fieldnames, extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)


# ---------- unique dir ----------

def _unique_dir(parent: Path, name: str) -> Path:
    target = parent / name
    i = 1
    while target.exists():
        target = parent / f"{name}_{i}"
        i += 1
    target.mkdir(parents=True, exist_ok=True)
    return target


# ---------- public API ----------

def _copy_unique(src_member: str, zf: zipfile.ZipFile, dest_dir: Path) -> Path:
    """Copy a zip member to dest_dir, deduplicating the filename if needed."""
    dest = dest_dir / Path(src_member).name
    base, suf = dest.stem, dest.suffix
    i = 1
    while dest.exists():
        dest = dest_dir / f"{base}_{i}{suf}"
        i += 1
    with zf.open(src_member) as f_in:
        dest.write_bytes(f_in.read())
    return dest


def extract_iar(
    iar_bytes: bytes,
    out_dir: Path,
    fallback_name: str = "integration",
) -> Tuple[List[Path], Dict]:
    """
    Extract an OIC .iar into out_dir/<code>/.

    Output structure:
      <code>/
        integration_info.txt
        connections/     ← appinstances .xml + parsed .txt
        mappings/        ← .xsl (XSLT transformations)
        schemas/         ← .xsd (XML schemas)
        wsdl/            ← .wsdl (service definitions)
        jca/             ← .jca (adapter configs)
        lookups/         ← .dvm (Domain Value Maps)
        scripts/         ← .js, .xq (custom functions)
        project/         ← project.xml, analysis.json, layout.json

    Returns (created_files, metadata_dict).
    """
    created: List[Path] = []
    metadata: Dict = {}

    try:
        with zipfile.ZipFile(io.BytesIO(iar_bytes)) as zf:
            names = zf.namelist()
            # Store full manifest for diagnostics (must survive metadata reassignment below)
            _manifest = [n for n in names if not n.endswith("/")]

            # 1. Project attributes — try multiple filename variants
            prop_files = [n for n in names if n.endswith("ics_project_attributes.properties")
                          or n.endswith("project.properties")
                          or n.endswith("ics_package_attributes.properties")]
            if prop_files:
                with zf.open(prop_files[0]) as f:
                    props = _parse_properties(f.read().decode("utf-8", errors="replace"))
                metadata = {
                    "name":        props.get("project_name", fallback_name),
                    "code":        props.get("project_code", ""),
                    "version":     props.get("project_version", ""),
                    "model_type":  props.get("modelType", ""),
                    "status":      props.get("project_persisted_state", ""),
                    "tags":        props.get("smartTags", ""),
                    "ics_version": props.get("lastUpdatedICSVersion", ""),
                    "package":     props.get("package_name", ""),
                }
            # Re-attach manifest after potential metadata reassignment
            metadata["_manifest"] = _manifest

            # Folder named after the integration name (readable), ID kept in report
            folder_name = _safe_name(metadata.get("name") or metadata.get("code") or fallback_name)
            integ_dir = _unique_dir(out_dir, folder_name)

            # ── Connections ────────────────────────────────────────
            # OIC stores connections under appinstances/ (various path depths)
            conn_files = [
                n for n in names
                if "appinstance" in n.lower()
                and n.lower().endswith(".xml")
                and not n.endswith("/")
            ]
            conn_rows: List[Dict[str, str]] = []
            if conn_files:
                conn_dir = integ_dir / "connections"
                conn_dir.mkdir(exist_ok=True)
                for cf in conn_files:
                    dest_xml = conn_dir / Path(cf).name
                    with zf.open(cf) as f_in:
                        dest_xml.write_bytes(f_in.read())
                    created.append(dest_xml)
                    ci = _parse_appinstance(dest_xml.read_bytes())
                    # Use filename as code fallback if parse returned nothing
                    code = ci.get("instanceCode") or Path(cf).stem
                    name = ci.get("displayName") or code
                    row = {
                        "Integration":  metadata.get("name", ""),
                        "ID":           metadata.get("code", ""),
                        "Connection":   name,
                        "Code":         code,
                        "Adapter Type": ci.get("adapterType", ""),
                        "Security":     ci.get("securityPolicy", ""),
                        "Status":       ci.get("status", ""),
                        "URL":          ci.get("connectionUrl", ""),
                    }
                    conn_rows.append(row)
                    # Human-readable .txt
                    lines = [f"{k:<14}: {v}" for k, v in row.items() if v]
                    fname = _safe_name(code) + ".txt"
                    (conn_dir / fname).write_text("\n".join(lines) + "\n", encoding="utf-8")
                    created.append(conn_dir / fname)
                # Write connections CSV
                csv_path = conn_dir / "connections.csv"
                _write_csv(csv_path, conn_rows, ["Integration", "ID", "Connection", "Code", "Adapter Type", "Security", "Status", "URL"])
                created.append(csv_path)
            metadata["_conn_rows"] = conn_rows

            # ── Schemas ────────────────────────────────────────────
            # Two sources of user schemas:
            #
            # 1. WSDL/XSD files generated from adapter configurations
            #    (resources/processor_N/, resources/application_N/, etc.)
            #
            # 2. nxsdmetadata.properties — JSON file that stores the
            #    ORIGINAL XML/sample file the user uploaded to define
            #    the schema for FTP/File adapters (key: SEL_SCHEMA_FILE_KEY).
            #    This is the "real" user schema (e.g. NC-INV-RECEPCIONES-OT-DM.xml).

            schema_files_in_zip = [
                n for n in names
                if not n.endswith("/")
                and "/resources/" in n
                and Path(n).suffix.lower() in (".xsd", ".wsdl")
                and Path(n).name not in _SYSTEM_SCHEMA_NAMES
                and not Path(n).name.lower().startswith("ics")
            ]
            nxsd_meta_files = [
                n for n in names
                if not n.endswith("/")
                and Path(n).name == "nxsdmetadata.properties"
            ]

            xsd_elements_map: Dict[str, List[str]] = {}
            schema_rows: List[Dict[str, str]] = []

            schema_dir_created = False
            def _ensure_schema_dir() -> Path:
                nonlocal schema_dir_created
                sd = integ_dir / "schemas"
                if not schema_dir_created:
                    sd.mkdir(exist_ok=True)
                    schema_dir_created = True
                return sd

            # Only user-uploaded schemas (from nxsdmetadata.properties) go into the ZIP.
            # Adapter-generated WSDLs/XSDs are discarded entirely.
            # Contains SEL_SCHEMA_FILE_KEY with the original content (XML, CSV row, JSON, EDI).
            # SCHEMA_OPTION_TYPE_KEY tells us the format.
            import json as _json
            for nf in nxsd_meta_files:
                try:
                    with zf.open(nf) as f:
                        nxsd_meta = _json.loads(f.read().decode("utf-8", errors="replace"))
                    schema_content = nxsd_meta.get("SEL_SCHEMA_FILE_KEY", "")
                    root_elem      = nxsd_meta.get("ZipSchemaElementName", "")
                    schema_type    = nxsd_meta.get("SCHEMA_OPTION_TYPE_KEY", "")
                    edi_msg        = nxsd_meta.get("EDI_MESSAGE", "")
                    edi_type       = nxsd_meta.get("EDI_TYPE", "")

                    if not schema_content:
                        continue

                    # Determine file type and display type
                    is_json = schema_type == "nxsdSchemaOptionsJSON"
                    is_csv  = schema_type == "nxsdSchemaOptionsCSV"
                    is_edi  = schema_type == "nxsdSchemaOptionsEDI"
                    # Default: XML

                    # Derive filename
                    if is_edi and edi_msg:
                        raw_name = edi_msg
                        file_ext = ".edi"
                        display_type = f"EDI {edi_type} {edi_msg}".strip()
                    elif is_json:
                        dm_match = re.search(r'datamodel:([^-\s>]+)', schema_content)
                        raw_name = dm_match.group(1).strip() if dm_match else root_elem or "schema"
                        file_ext = ".json"
                        display_type = "JSON (muestra)"
                    elif is_csv:
                        dm_match = re.search(r'(?:datamodel:|CSV file:)\s*([^\s\n>\'\"]+)', schema_content)
                        raw_name = dm_match.group(1).strip() if dm_match else root_elem or "schema"
                        file_ext = ".xml"  # CSV schemas are saved as XML structure
                        display_type = "CSV → XML (muestra)"
                    else:
                        # XML: look for Analytics Publisher datamodel comment
                        dm_match = re.search(r'datamodel:([^-\s>]+)', schema_content)
                        raw_name = dm_match.group(1).strip() if dm_match else root_elem or "schema"
                        file_ext = ".xml"
                        display_type = "XML (muestra)"

                    schema_fname = _safe_name(raw_name.replace("_", "-").strip("-")) + file_ext
                    dest_nxsd = _ensure_schema_dir() / schema_fname
                    base_n, suf_n = dest_nxsd.stem, dest_nxsd.suffix
                    ix = 1
                    while dest_nxsd.exists():
                        dest_nxsd = dest_nxsd.parent / f"{base_n}_{ix}{suf_n}"
                        ix += 1
                    dest_nxsd.write_text(schema_content, encoding="utf-8")
                    created.append(dest_nxsd)

                    # Extract field/element names
                    elems_nxsd: List[str] = []
                    if is_json:
                        try:
                            doc = _json.loads(schema_content)
                            if isinstance(doc, dict):
                                # Get top-level keys, then first nested object's keys
                                elems_nxsd = list(doc.keys())[:5]
                                for v in doc.values():
                                    if isinstance(v, dict):
                                        elems_nxsd += [k for k in v.keys() if k not in elems_nxsd][:10]
                                        break
                        except Exception:
                            if root_elem:
                                elems_nxsd = [root_elem]
                    elif is_edi:
                        elems_nxsd = [s[:3] for s in schema_content.splitlines()
                                      if s and not s.startswith("UN") and len(s) >= 3][:10]
                        elems_nxsd = list(dict.fromkeys(elems_nxsd))  # deduplicate
                    else:
                        # XML / CSV-as-XML
                        try:
                            r2 = etree.fromstring(schema_content.encode("utf-8"), etree.XMLParser(recover=True))
                            elems_nxsd = [r2.tag.split("}")[-1]]
                            for child in r2:
                                tag = child.tag.split("}")[-1]
                                if tag not in elems_nxsd:
                                    elems_nxsd.append(tag)
                        except Exception:
                            if root_elem:
                                elems_nxsd = [root_elem]

                    xsd_elements_map[dest_nxsd.name] = elems_nxsd
                    schema_rows.append({
                        "Integration": metadata.get("name", ""),
                        "ID":          metadata.get("code", ""),
                        "Schema File": dest_nxsd.name,
                        "Formato":     display_type,
                        "Elementos":   ", ".join(elems_nxsd),
                    })
                except Exception:
                    pass

            if schema_rows:
                csv_path = _ensure_schema_dir() / "schemas.csv"
                _write_csv(csv_path, schema_rows, ["Integration", "ID", "Schema File", "Formato", "Elementos"])
                created.append(csv_path)
            metadata["_xsd_elements"] = xsd_elements_map
            metadata["_schema_rows"] = schema_rows

            # ── Lookups (DVM) ──────────────────────────────────────
            dvm_files = [n for n in names if n.lower().endswith(".dvm") and not n.endswith("/")]
            parsed_dvms: List[Dict] = []
            if dvm_files:
                lk_dir = integ_dir / "lookups"
                lk_dir.mkdir(exist_ok=True)
                for df in dvm_files:
                    dest_raw = _copy_unique(df, zf, lk_dir)
                    created.append(dest_raw)
                    dvm = parse_dvm(dest_raw.read_bytes())
                    parsed_dvms.append(dvm)
                    # CSV per DVM (columns = DVM columns)
                    if dvm.get("columns") and dvm.get("rows"):
                        csv_dvm = lk_dir / (dest_raw.stem + ".csv")
                        _write_csv(csv_dvm, [dict(zip(dvm["columns"], row)) for row in dvm["rows"]], dvm["columns"])
                        created.append(csv_dvm)
            metadata["_dvms"] = parsed_dvms

            # ── XSL scan (in-memory, no files saved) ──────────────
            # Scan XSL files to find dvm:lookupValue() calls → which
            # integration + action uses which DVM key.
            xsl_files_in_zip = [n for n in names if n.lower().endswith(".xsl") and not n.endswith("/")]
            xsl_usages: List[Dict[str, str]] = []
            for xf in xsl_files_in_zip:
                try:
                    with zf.open(xf) as f:
                        xsl_text = f.read().decode("utf-8", errors="replace")
                    for usage in scan_xsl_for_lookups(xsl_text, xf):
                        usage["integration"] = metadata.get("name", fallback_name)
                        xsl_usages.append(usage)
                except Exception:
                    pass
            # Cross-reference usages with DVM rows (for standalone .iar)
            if xsl_usages and parsed_dvms:
                dvm_idx: Dict[str, Dict[str, Dict[str, str]]] = {}
                for dvm in parsed_dvms:
                    cols = dvm.get("columns", [])
                    col_map = {c: i for i, c in enumerate(cols)}
                    rbk: Dict[str, Dict[str, str]] = {}
                    for row in dvm.get("rows", []):
                        for col, idx in col_map.items():
                            if idx < len(row) and row[idx]:
                                rbk.setdefault(row[idx], dict(zip(cols, row)))
                    dvm_idx[dvm["name"]] = rbk
                for u in xsl_usages:
                    entry = dvm_idx.get(u["dvm_name"], {}).get(u.get("lookup_key", ""), {})
                    u["resolved_value"] = entry.get(u.get("target_col", ""), "")
            metadata["_lookup_usages"] = xsl_usages

            # ── Libraries / Scripts + function inventory ───────────
            # OIC libraries come in two forms:
            #   1. Inline JS/XQ/Groovy scripts stored directly in the .iar
            #   2. Compiled API libraries (.jar) in icspackage/apilibrary/<CODE>/
            #      accompanied by a metadata .xml listing functions
            script_files_in_zip = [
                n for n in names
                if any(n.lower().endswith(e) for e in (".js", ".xq", ".groovy"))
                and not n.endswith("/")
            ]
            # apilibrary XML metadata files (one per compiled library)
            apilibrary_xml_files = [
                n for n in names
                if "/apilibrary/" in n.lower()
                and n.lower().endswith(".xml")
                and not n.endswith("/")
            ]
            lib_functions: Dict[str, List[str]] = {}   # {lib_display_name: [func_names]}
            scripts_dir_created = False

            def _ensure_scripts_dir() -> Path:
                nonlocal scripts_dir_created
                sd = integ_dir / "libraries"
                if not scripts_dir_created:
                    sd.mkdir(exist_ok=True)
                    scripts_dir_created = True
                return sd

            # Inline scripts
            for sf in script_files_in_zip:
                dest = _copy_unique(sf, zf, _ensure_scripts_dir())
                created.append(dest)
                if dest.suffix.lower() == ".js":
                    try:
                        funcs = parse_js_functions(dest.read_text(encoding="utf-8", errors="replace"))
                        lib_functions[dest.name] = funcs
                    except Exception:
                        pass

            # Compiled apilibrary (JAR) — the JAR is itself a ZIP containing the JS source.
            # Extract the JS file from inside the JAR and parse it normally.
            for af in apilibrary_xml_files:
                with zf.open(af) as f:
                    xml_bytes = f.read()
                lib_info = parse_apilibrary_xml(xml_bytes)
                lib_name = lib_info.get("name") or Path(af).stem
                # Find the companion .jar
                af_dir = af.rsplit("/", 1)[0] + "/"
                jar_in_zip = next(
                    (n for n in names if n.startswith(af_dir) and n.lower().endswith(".jar")),
                    None,
                )
                js_extracted = False
                if jar_in_zip:
                    try:
                        with zf.open(jar_in_zip) as jf:
                            jar_bytes = jf.read()
                        with zipfile.ZipFile(io.BytesIO(jar_bytes)) as inner_zip:
                            js_names = [n for n in inner_zip.namelist() if n.lower().endswith(".js")]
                            for js_name in js_names:
                                js_content = inner_zip.read(js_name)
                                safe_js = _safe_name(lib_name) + ".js"
                                dest_js = _ensure_scripts_dir() / safe_js
                                base2, suf2 = dest_js.stem, dest_js.suffix
                                i2 = 1
                                while dest_js.exists():
                                    dest_js = dest_js.parent / f"{base2}_{i2}{suf2}"
                                    i2 += 1
                                dest_js.write_bytes(js_content)
                                created.append(dest_js)
                                try:
                                    funcs = parse_js_functions(js_content.decode("utf-8", errors="replace"))
                                    lib_functions[dest_js.name] = funcs
                                except Exception:
                                    if lib_info.get("functions"):
                                        lib_functions[dest_js.name] = lib_info["functions"]
                                js_extracted = True
                    except Exception:
                        pass
                # Fallback: save XML metadata if JS couldn't be extracted
                if not js_extracted:
                    safe_lib = _safe_name(lib_name) + ".xml"
                    dest_xml = _ensure_scripts_dir() / safe_lib
                    base3, suf3 = dest_xml.stem, dest_xml.suffix
                    i3 = 1
                    while dest_xml.exists():
                        dest_xml = dest_xml.parent / f"{base3}_{i3}{suf3}"
                        i3 += 1
                    dest_xml.write_bytes(xml_bytes)
                    created.append(dest_xml)
                    if lib_info.get("functions"):
                        lib_functions[dest_xml.name] = lib_info["functions"]

            metadata["_lib_functions"] = lib_functions

            # ── project.xml → action/schema map + flow diagram ────────
            proj_candidates = [n for n in names if Path(n).name == "project.xml" and not n.endswith("/")]
            action_schema_map: List[Dict] = []
            flow_mermaid: str = ""
            flow_steps: List[Dict] = []
            if proj_candidates:
                with zf.open(proj_candidates[0]) as f:
                    proj_xml_bytes = f.read()
                action_schema_map = parse_project_xml(proj_xml_bytes)
                for a in action_schema_map:
                    a["integration"] = metadata.get("name", fallback_name)
                # Flow diagram
                integ_name = metadata.get("name") or metadata.get("code") or fallback_name
                flow_steps = parse_flow_from_project_xml(proj_xml_bytes)
                flow_mermaid = build_mermaid_flow(flow_steps, integ_name)
                if flow_mermaid:
                    flow_path = integ_dir / "flow_diagram.md"
                    flow_path.write_text(
                        f"# Flujo: {integ_name}\n\n```mermaid\n{flow_mermaid}\n```\n",
                        encoding="utf-8",
                    )
                    created.append(flow_path)
            metadata["_action_schemas"] = action_schema_map
            metadata["_flow_steps"]   = flow_steps
            metadata["_flow_mermaid"] = flow_mermaid

            # ── Library function usage in XSL ─────────────────────
            # Build flat map {func_name: lib_file} from all libraries
            all_known_funcs: Dict[str, str] = {
                fn: lib
                for lib, fns in lib_functions.items()
                for fn in fns
            }
            lib_usages: List[Dict[str, str]] = []
            if all_known_funcs and xsl_files_in_zip:
                for xf in xsl_files_in_zip:
                    try:
                        with zf.open(xf) as f:
                            xsl_text = f.read().decode("utf-8", errors="replace")
                        calls = scan_xsl_for_library_calls(xsl_text, all_known_funcs, xf)
                        for c in calls:
                            c["integration"] = metadata.get("name", fallback_name)
                        lib_usages.extend(calls)
                    except Exception:
                        pass
            metadata["_lib_usages"] = lib_usages

            # ── Reports (same as .par, but scoped to this single .iar) ─
            integ_name = metadata.get("name") or metadata.get("code") or fallback_name

            # ── Integration summary report (always generated) ──────
            lookup_usages   = metadata.get("_lookup_usages", [])
            action_schemas  = metadata.get("_action_schemas", [])
            conn_rows_rep   = metadata.get("_conn_rows", [])
            schema_rows_rep = metadata.get("_schema_rows", [])
            dvms_rep        = metadata.get("_dvms", [])
            lib_funcs_rep   = metadata.get("_lib_functions", {})

            report_lines = [
                f"# Reporte: {integ_name}",
                "",
                "## Información general",
                f"- **Nombre:** {metadata.get('name', '')}",
                f"- **Código:** {metadata.get('code', '')}",
                f"- **Versión:** {metadata.get('version', '')}",
                f"- **Tipo:** {metadata.get('model_type', '')}",
                f"- **Estado:** {metadata.get('status', '')}",
                f"- **Tags:** {metadata.get('tags', '')}",
                "",
            ]

            if flow_mermaid:
                report_lines += ["## Flujo", "", f"```mermaid\n{flow_mermaid}\n```", ""]

            if conn_rows_rep:
                report_lines += ["## Conexiones", ""]
                for c in conn_rows_rep:
                    report_lines.append(f"- **{c.get('Connection','')}** (`{c.get('Code','')}`) — {c.get('Adapter Type','')} | {c.get('URL','')}")
                report_lines.append("")

            if schema_rows_rep:
                report_lines += ["## Schemas (subidos por usuario)", ""]
                for s in schema_rows_rep:
                    report_lines.append(f"- `{s.get('Schema File','')}` [{s.get('Formato','')}] → {s.get('Elementos','')}")
                report_lines.append("")

            if dvms_rep:
                report_lines += ["## Lookups (DVMs)", ""]
                for d in dvms_rep:
                    cols = " | ".join(d.get("columns", []))
                    report_lines.append(f"- **{d['name']}** — columnas: {cols} ({len(d.get('rows',[]))} filas)")
                report_lines.append("")

            if lib_funcs_rep:
                report_lines += ["## Librerías", ""]
                for lib, funcs in lib_funcs_rep.items():
                    report_lines.append(f"- `{lib}`: {', '.join(funcs)}")
                report_lines.append("")

            if lookup_usages:
                report_lines += ["## Uso de Lookups en mapeos", ""]
                for u in lookup_usages:
                    report_lines.append(f"- DVM `{u.get('dvm_name','')}` · col `{u.get('source_col','')}` → `{u.get('target_col','')}` · acción: {u.get('action','')}")
                report_lines.append("")

            rpt_path = integ_dir / "integration_report.md"
            rpt_path.write_text("\n".join(report_lines), encoding="utf-8")
            created.append(rpt_path)

            # Lookup usage report
            if lookup_usages:
                rows = [{
                    "Lookup (DVM)":    u.get("dvm_name", ""),
                    "Clave buscada":   u.get("lookup_key", ""),
                    "Columna origen":  u.get("source_col", ""),
                    "Columna destino": u.get("target_col", ""),
                    "Valor resuelto":  u.get("resolved_value", ""),
                    "Integración":     u.get("integration", ""),
                    "Acción":          u.get("action", ""),
                } for u in lookup_usages]
                p = integ_dir / "lookup_report.csv"
                _write_csv(p, rows, ["Lookup (DVM)", "Clave buscada", "Columna origen", "Columna destino", "Valor resuelto", "Integración", "Acción"])
                created.append(p)

            # Schema usage report
            action_schemas = metadata.get("_action_schemas", [])
            if action_schemas:
                rows = []
                for a in action_schemas:
                    for s in a.get("schemas", []):
                        rows.append({"Integración": a.get("integration", ""), "Acción": a.get("name", ""), "Tipo": a.get("type", ""), "Schema": s})
                if rows:
                    p = integ_dir / "schema_usage_report.csv"
                    _write_csv(p, rows, ["Integración", "Acción", "Tipo", "Schema"])
                    created.append(p)

            # Library usage report
            if lib_usages:
                p = integ_dir / "library_usage_report.csv"
                _write_csv(p, lib_usages, ["integration", "library", "func_name", "action"])
                created.append(p)

    except Exception as e:
        err_dir = out_dir / _safe_name(fallback_name)
        err_dir.mkdir(parents=True, exist_ok=True)
        err = err_dir / "ERROR.txt"
        err.write_text(f"Failed to extract: {e}\n", encoding="utf-8")
        created.append(err)

    return created, metadata


def extract_par(par_bytes: bytes, out_root: Path) -> Tuple[List[Path], Dict]:
    """
    Extract an OIC .par package (bundle of .iar files).
    Returns (created_files, package_metadata).
    """
    created: List[Path] = []
    pkg_meta: Dict = {}

    try:
        with zipfile.ZipFile(io.BytesIO(par_bytes)) as zf:
            names = zf.namelist()

            # Package attributes
            pkg_props = [n for n in names if n == "ics_package_attributes.properties"]
            if pkg_props:
                with zf.open(pkg_props[0]) as f:
                    props = _parse_properties(f.read().decode("utf-8", errors="replace"))
                pkg_meta = {
                    "name":      props.get("package_name", ""),
                    "smart_tags": props.get("smart_tags", ""),
                }

            # Process embedded .iar files
            all_dvms: List[Dict] = []
            all_conn_rows: List[Dict[str, str]] = []
            all_schema_rows: List[Dict[str, str]] = []
            all_xsd_elements: Dict[str, List[str]] = {}
            all_lookup_usages: List[Dict[str, str]] = []
            all_action_schemas: List[Dict] = []
            all_lib_usages: List[Dict[str, str]] = []
            all_lib_functions: Dict[str, List[str]] = {}  # {lib_filename: [funcs]}
            # {integration_name: mermaid_string} — one flow per .iar
            all_flows: Dict[str, str] = {}
            all_flows_steps: Dict[str, List[Dict]] = {}

            for iar_name in sorted(n for n in names if n.endswith(".iar")):
                fallback = _integ_name_from_stem(Path(iar_name).stem)
                with zf.open(iar_name) as f:
                    new_files, meta = extract_iar(f.read(), out_root, fallback)
                created.extend(new_files)
                all_dvms.extend(meta.get("_dvms", []))
                all_conn_rows.extend(meta.get("_conn_rows", []))
                all_schema_rows.extend(meta.get("_schema_rows", []))
                all_xsd_elements.update(meta.get("_xsd_elements", {}))
                all_lookup_usages.extend(meta.get("_lookup_usages", []))
                all_action_schemas.extend(meta.get("_action_schemas", []))
                all_lib_usages.extend(meta.get("_lib_usages", []))
                integ_display = meta.get("name") or meta.get("code") or fallback
                if meta.get("_flow_mermaid"):
                    all_flows[integ_display] = meta["_flow_mermaid"]
                if meta.get("_flow_steps"):
                    all_flows_steps[integ_display] = meta["_flow_steps"]
                for lib, funcs in meta.get("_lib_functions", {}).items():
                    all_lib_functions.setdefault(lib, []).extend(funcs)

            # ── Package-level combined CSVs ────────────────────────
            if all_conn_rows:
                p = out_root / "all_connections.csv"
                _write_csv(p, all_conn_rows, ["Integration", "ID", "Connection", "Code", "Adapter Type", "Security", "Status", "URL"])
                created.append(p)

            if all_schema_rows:
                p = out_root / "all_schemas.csv"
                _write_csv(p, all_schema_rows, ["Integration", "ID", "Schema File", "Elements"])
                created.append(p)

            # ── De-duplicate DVMs by name ──────────────────────────
            seen_dvms: Dict[str, Dict] = {}
            for d in all_dvms:
                if d["name"] and d["name"] not in seen_dvms:
                    seen_dvms[d["name"]] = d
            deduped_dvms = list(seen_dvms.values())
            pkg_meta["_dvms"] = deduped_dvms
            pkg_meta["_xsd_elements"] = all_xsd_elements
            pkg_meta["_flows"] = all_flows           # {integ_name: mermaid_str}
            pkg_meta["_flows_steps"] = all_flows_steps  # {integ_name: [step_dicts]}

            # ── Cross-reference: enrich usages with resolved DVM value ──
            if all_lookup_usages and deduped_dvms:
                dvm_index: Dict[str, Dict[str, Dict[str, str]]] = {}
                for dvm in deduped_dvms:
                    cols = dvm.get("columns", [])
                    col_idx = {c: i for i, c in enumerate(cols)}
                    row_by_key: Dict[str, Dict[str, str]] = {}
                    for row in dvm.get("rows", []):
                        for col, idx in col_idx.items():
                            if idx < len(row) and row[idx]:
                                row_by_key.setdefault(row[idx], dict(zip(cols, row)))
                    dvm_index[dvm["name"]] = row_by_key

                for u in all_lookup_usages:
                    entry = dvm_index.get(u["dvm_name"], {}).get(u.get("lookup_key", ""), {})
                    u["resolved_value"] = entry.get(u.get("target_col", ""), "")

            pkg_meta["_lookup_usages"] = all_lookup_usages

            # ── Schema usage report CSV ───────────────────────────
            if all_action_schemas:
                schema_usage_rows = []
                for a in all_action_schemas:
                    for s in (a.get("schemas") or ["—"]):
                        schema_usage_rows.append({
                            "Integración": a.get("integration", ""),
                            "Acción":      a.get("name", ""),
                            "Tipo":        a.get("type", ""),
                            "Schema":      s,
                        })
                p = out_root / "schema_usage_report.csv"
                _write_csv(p, schema_usage_rows, ["Integración", "Acción", "Tipo", "Schema"])
                created.append(p)
                pkg_meta["_action_schemas"] = all_action_schemas

            # ── Library usage report CSV ───────────────────────────
            if all_lib_usages:
                p = out_root / "library_usage_report.csv"
                _write_csv(p, all_lib_usages, ["integration", "library", "func_name", "action"])
                created.append(p)
            pkg_meta["_lib_usages"] = all_lib_usages
            pkg_meta["_lib_functions"] = all_lib_functions

            # ── Lookup report CSV ──────────────────────────────────
            if all_lookup_usages:
                report_rows = []
                for u in all_lookup_usages:
                    report_rows.append({
                        "Lookup (DVM)":    u.get("dvm_name", ""),
                        "Clave buscada":   u.get("lookup_key", ""),
                        "Columna origen":  u.get("source_col", ""),
                        "Columna destino": u.get("target_col", ""),
                        "Valor resuelto":  u.get("resolved_value", ""),
                        "Integración":     u.get("integration", ""),
                        "Acción":          u.get("action", ""),
                    })
                rpt = out_root / "lookup_report.csv"
                _write_csv(rpt, report_rows, ["Lookup (DVM)", "Clave buscada", "Columna origen", "Columna destino", "Valor resuelto", "Integración", "Acción"])
                created.append(rpt)

    except Exception as e:
        err = out_root / "EXTRACT_ERROR.txt"
        err.write_text(f"Failed to extract .par: {e}\n", encoding="utf-8")
        created.append(err)

    return created, pkg_meta
