# Oracle Export Toolkit

A Streamlit web app for extracting and organizing Oracle Cloud artifacts — supports both **OTBI / BI Publisher** exports and **Oracle Integration Cloud (OIC)** packages.

![Python](https://img.shields.io/badge/Python-3.9+-blue) ![Streamlit](https://img.shields.io/badge/Streamlit-1.32+-red)

---

## Features

### Tab 1 — OTBI / BI Publisher

Processes Oracle BI Publisher export files and extracts their contents in an organized structure.

| Format | What it does |
|--------|-------------|
| `.xdmz` | Extracts SQL queries from `dataSets` and `valueSets` in `*_datamodel.xdm` |
| `.xdoz` | Extracts report templates (`.rtf`, `.xlsx`, `.xsl`, `.pptx`, …) |
| `.xdrz` | Container — processes all inner `.xdmz` and `.xdoz`, preserving the catalog folder structure |

**Output includes:**
- SQL files per dataset and valueSet
- Report templates organized by model
- Original catalog paths from BI Publisher metadata
- Role-based security report

### Tab 2 — OIC / Integrations

Processes Oracle Integration Cloud export files and surfaces their internal structure.

| Format | What it does |
|--------|-------------|
| `.iar` | Single integration — extracts metadata, connections, XSL mappings, schemas, libraries |
| `.par` | Package — processes each contained `.iar` into its own folder |

**Output includes:**
- `integration_info.txt` with integration metadata and tags
- Connection details per adapter
- XSL transformation files
- XSD / WSDL schemas
- Domain Value Maps (DVMs / lookups) with usage tracking across XSL files
- JavaScript libraries with function index and call detection
- Mermaid flowchart of the integration flow

---

## Getting Started

### Requirements

- Python 3.9+

### Install & Run

```bash
pip install -r requirements.txt
streamlit run app.py
```

Or on Windows, double-click `run.bat` — it sets up a virtual environment and installs dependencies automatically.

Open [http://localhost:8501](http://localhost:8501) in your browser.

---

## Output Structure

### OTBI / BI Publisher

```
<export_name>_OUT/
└── <model_name>/
    ├── Catalog/
    │   └── <original_file>
    ├── sql/
    │   ├── datasets/
    │   │   └── <dataset_name>.sql
    │   └── valueSets/
    │       └── <valueset_name>.sql
    └── report_templates/
        └── <template_file>
```

### OIC / Integrations

```
<package_name>_OUT/
└── <integration_name>/
    ├── integration_info.txt
    ├── connections/
    │   └── <connection_name>.txt
    ├── mappings/
    │   └── <xsl_file>.xsl
    ├── schemas/
    │   └── <schema_file>.xsd
    ├── lookups/
    │   └── <dvm_name>.dvm
    └── libraries/
        └── <library_file>.js
```

---

## Project Structure

```
oracle-export-toolkit/
├── app.py              # Streamlit UI — tabs, file upload, result rendering
├── utils_bip.py        # BI Publisher utilities — ZIP extraction, XDM parsing, SQL writing
├── utils_oic.py        # OIC utilities — IAR/PAR extraction, DVM parsing, flow diagrams
├── launch.py           # Cross-platform launcher with automatic venv setup
├── run.bat             # Windows launcher
└── requirements.txt    # Python dependencies
```

---

## License

MIT
