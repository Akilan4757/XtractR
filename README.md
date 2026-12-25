<p align="center">
  <img src="https://img.shields.io/badge/XtractR-Forensic%20Platform-0d1117?style=for-the-badge&labelColor=161b22&color=58a6ff" alt="XtractR" />
</p>

<h1 align="center">XtractR</h1>

See [`docs/PLATFORM_MATURITY_PLAN.md`](docs/PLATFORM_MATURITY_PLAN.md) for the maturity roadmap that grows orchestration, tool integrations, supervised AI and validation around the existing evidence-preserving pipeline without replacing XtractR's Android-first core.

The restored CASE/UCO exporter is now exposed as a **core-database adapter**: run `python main.py export-case-uco --case-dir <case-dir>` before the final `export` command so the resulting JSON-LD can be covered by the signed export manifest. It does not create a second case database or investigator identity.

> **Project identity:** XtractR remains an Android-first, evidence-preserving extraction pipeline: source ingest/baseline → artifact parsing → timeline/report → signed, independently verifiable export. Broader platform plugins are optional extensions; they do not replace that original workflow. The original `orchestrator/` compatibility code and CASE/UCO exporter are restored; only the UCO path has an adapter to the active core DB. Several old report-builder files are empty placeholders, not working reporting implementations. The legacy signing interface now requires a passphrase and stores encrypted private keys. Current production flows should continue using `core/` and `core.crypto.IdentityManager`.

<p align="center">
  <strong>Digital Forensics Evidence Extraction Engine</strong><br/>
  <em>Cryptographically sealed artifact extraction pipeline for Android devices</em>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/python-3.10+-3776AB?style=flat-square&logo=python&logoColor=white" />
  <img src="https://img.shields.io/badge/crypto-Ed25519-6C3483?style=flat-square" />
  <img src="https://img.shields.io/badge/integrity-Merkle%20Trees-1ABC9C?style=flat-square" />
  <img src="https://img.shields.io/badge/status-Research-yellow?style=flat-square" />
  <img src="https://img.shields.io/badge/platform-Linux-FCC624?style=flat-square&logo=linux&logoColor=black" />
</p>


## What is XtractR?

**XtractR** is a forensic evidence extraction and analysis engine for Android device data. It processes device extractions through a cryptographically sealed pipeline — from raw artifact parsing to signed, timestamped evidence bundles.

Every action is logged in an immutable Merkle-chained custody ledger. Every evidence file is baselined, hashed, and sealed. Every output is digitally signed with Ed25519 keys.

---

## Key Features

| Feature | Description |
|---|---|
| 🔗 **Merkle-Chained Custody Ledger** | Dual-ledger system (SQLite + JSONL) with hash-linked event chains — any modification breaks the chain |
| 🛡️ **Cryptographic Sealing** | Ed25519 digital signatures + RFC 3161 timestamping for every critical artifact |
| 🗂️ **Virtual File System** | Read-only VFS abstraction supporting raw directories, ZIP/TAR archives, and E01/RAW disk images |
| 🔌 **Zero-Trust Plugin Engine** | Process-isolated parsers with pre-execution integrity checks — plugins are re-hashed before every run |
| 🔒 **TOCTOU Defense** | Pre-export re-hash of all evidence files detects tampering between scan and seal |
| ✅ **Independent Verifier** | Standalone `xtractr_verify.py` audits case integrity without the main platform |
| 📊 **Interactive HTML Report** | Multi-tab forensic report with views for each artifact category |

---

## Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                     XtractR Forensic Pipeline                   │
├─────────────────────────────────────────────────────────────────┤
│                                                                 │
│  main.py ─── CLI Entry Point                                    │
│     │                                                           │
│     ├── init ──────► Identity (Ed25519) + Database + Env Boot   │
│     ├── ingest ────► VFS Mount (Dir / ZIP / E01)                │
│     ├── scan ──────► SHA-256 Baseline of All Evidence Files     │
│     ├── run-plugins► Zero-Trust Plugin Execution                │
│     │                  ├── SMS Parser                           │
│     │                  ├── Call Log Parser                      │
│     │                  ├── Contacts Parser                      │
│     │                  ├── Chrome History Parser                │
│     │                  ├── WhatsApp / Telegram / Instagram      │
│     │                  ├── Email Parser                         │
│     │                  ├── Media Scanner (EXIF + Hashing)       │
│     │                  ├── Location Parser                      │
│     │                  ├── Installed Apps Parser                │
│     │                  └── Accounts Parser                      │
│     ├── process ───► Timeline Construction + Correlation        │
│     ├── report ────► HTML Report Generation                     │
│     └── export ────► TOCTOU Check → Merkle Seal → Sign → ZIP    │
│                                                                 │
│  xtractr_verify.py ─── Independent Post-Export Verifier         │
│     ├── Dual Ledger Consistency (JSONL ↔ SQLite)                │
│     ├── Merkle Root Recomputation                               │
│     ├── Signature Verification (Ed25519)                        │
│     └── TSA Token Validation                                    │
│                                                                 │
└─────────────────────────────────────────────────────────────────┘
```

---

## Project Structure

```
XtractR/
├── main.py                     # CLI entry point
├── xtractr_verify.py           # Standalone integrity verifier
├── XtractR.sh                  # Shell launcher
├── Dockerfile                  # Container deployment
├── Makefile                    # Build & run automation
├── requirements.txt            # Python dependencies
├── .env.forensic               # Deterministic execution environment
│
├── core/                       # Engine core
│   ├── crypto.py               # Ed25519 key management & signing
│   ├── database.py             # SQLite case database + dual ledger
│   ├── baseline.py             # Evidence file hashing & drift detection
│   ├── plugin_engine.py        # Zero-trust plugin orchestrator
│   ├── export.py               # Bundle creation & sealing
│   ├── integrity.py            # Merkle tree computation
│   ├── timeline.py             # Deterministic timeline builder
│   ├── correlation.py          # Cross-artifact correlation
│   ├── ingest.py               # Evidence source ingestion
│   ├── tsa.py                  # RFC 3161 timestamp authority client
│   ├── reporting/              # HTML report generator
│   └── vfs/                    # Virtual File System (Dir / ZIP / E01)
│
├── plugins/                    # Artifact parsers (process-isolated)
│   ├── sms_parser.py           # SMS/MMS extraction
│   ├── calllog_parser.py       # Call history
│   ├── contacts_parser.py      # Contacts database
│   ├── chrome_history_parser.py# Browser history
│   ├── whatsapp_parser.py      # WhatsApp messages
│   ├── telegram_parser.py      # Telegram messages
│   ├── instagram_parser.py     # Instagram data
│   ├── email_parser.py         # Email extraction
│   ├── media_scanner.py        # Media files (EXIF, hashing)
│   ├── location_parser.py      # GPS & location data
│   ├── installed_apps_parser.py# Installed packages
│   └── accounts_parser.py      # Device accounts
│
├── orchestrator/               # Pipeline orchestration
├── tests/                      # Test suite (17 test files)
└── docs/                       # Documentation
```

---

## Getting Started

### Prerequisites

- **Python 3.10+**
- **Linux** (tested on Kali, Ubuntu, Debian)
- Optional: `pytsk3` and `libewf-python` for disk image support

### Installation

```bash
git clone https://github.com/Akilan4757/XtractR.git
cd XtractR

python3 -m venv venv
source venv/bin/activate

pip install -r requirements.txt
```

### Usage

```bash
# Initialize a new case
python3 main.py init \
  --case-id "CASE_001" \
  --output ./cases/my_case \
  --investigator-name "Officer Name"

# Link evidence source
python3 main.py ingest --case-dir ./cases/my_case --source /path/to/evidence

# Baseline all evidence files
python3 main.py scan --case-dir ./cases/my_case

# Run all parsers
python3 main.py run-plugins --case-dir ./cases/my_case

# Build timeline & correlations
python3 main.py process --case-dir ./cases/my_case

# Generate report
python3 main.py report --case-dir ./cases/my_case

# Seal & export evidence bundle
python3 main.py export --case-dir ./cases/my_case
```

---

## Security Model

| Component | Algorithm | Purpose |
|---|---|---|
| **Digital Signatures** | Ed25519 | Binds investigator identity to outputs |
| **File Integrity** | SHA-256 | Hashes every evidence file and artifact |
| **Merkle Trees** | SHA-256 binary tree | Aggregates hashes into verifiable roots |
| **Key Encryption** | scrypt (BestAvailableEncryption) | Protects private key with passphrase |
| **Timestamping** | RFC 3161 TSA | External time proof via trusted authority |

### Tamper Detection

```
Modify a DB row     → Breaks log_root  → seal.json verification fails
Modify evidence file → Breaks TOCTOU    → Export aborts (exit code 10)
Modify sealed bundle → Breaks manifest  → xtractr_verify.py detects
Modify plugin code   → Breaks code hash → Plugin engine refuses execution
```

### Independent Verification

```bash
python3 xtractr_verify.py --case-dir ./unzipped_bundle --pub-key ./investigator.pub
```

---

## Docker

```bash
docker build -t xtractr .
docker run --env-file .env.forensic \
  -v /path/to/evidence:/evidence:ro \
  -v /path/to/output:/output \
  xtractr init --case-id CASE_001 --output /output/case --investigator-name "Officer"
```

---

## Testing

```bash
pytest tests/ -v
```

---

## Documentation

| Document | Description |
|---|---|
| [Technical Architecture](XTRACTR_TECHNICAL_ARCHITECTURE.md) | System architecture deep-dive |
| [Architecture Overview](docs/ARCHITECTURE.md) | System diagrams and data flow |
| [Threat Model](THREAT_MODEL.md) | Adversary profiles and defense surface |
| [Forensic Integrity](docs/forensic_integrity.md) | Integrity model documentation |

---

## License

**Proprietary — Personal Use & Research Only**

See [LICENSE](LICENSE) for full terms. You may use this software for personal, non-commercial, and research purposes only. Redistribution, modification, and commercial use are not permitted without written consent.

© 2026 Akilan. All rights reserved.

---

---

## System, Evidence & Integrity Graphs

Unified reference containing all 11 architecture, evidence-linking, cryptographic, custody, verification, threat, plugin, and testing graphs for the XtractR codebase.

### Table of Contents

1. [Evidence Folder & Export Linking Graph](#1-evidence-folder--export-linking-graph)
2. [Complete File & Signature Integrity Graph](#2-complete-file--signature-integrity-graph)
3. [Step-by-Step Verification Flowchart](#3-step-by-step-verification-flowchart)
4. [Key Lifecycle & Cryptographic Identity Graph](#4-key-lifecycle--cryptographic-identity-graph)
5. [Chain-of-Custody Event Graph](#5-chain-of-custody-event-graph-dual-sqlite--jsonl-ledger)
6. [TOCTOU & Tamper Detection Attack-Path Graph](#6-toctou--tamper-detection-attack-path-graph)
7. [Plugin Execution & Derived Artifact Lineage Graph](#7-plugin-execution--derived-artifact-lineage-graph)
8. [Timeline → Correlation → Report Data Flow Graph](#8-timeline--correlation--report-data-flow-graph)
9. [End-to-End Case Lifecycle State Machine](#9-end-to-end-case-lifecycle-state-machine)
10. [RFC 3161 Timestamping (TSA) & Failure Taxonomy Graph](#10-rfc-3161-timestamping-tsa--failure-taxonomy-graph)
11. [Test Suite & Verification Parity Graph](#11-test-suite--verification-parity-graph)

---

### 1. Evidence Folder & Export Linking Graph

**Sources:** `main.py`, `core/ingest.py`, `core/baseline.py`, `core/database.py`, `core/export.py`, `xtractr_verify.py`

```mermaid
flowchart TD
    %% ── 1. SOURCE EVIDENCE ──
    subgraph SRC["1. Original Evidence Source (Read-Only, External)"]
        EVID["Evidence Folder / Archive / Image<br/>(Dir | .zip/.tar | .dd/.raw/.img/.e01)"]
    end

    %% ── 2. INGEST & VFS ──
    subgraph INGEST["2. Ingest & Virtual Filesystem (No Copy Made)"]
        MAIN_ING["main.py ingest"]
        META["case.db: case_metadata<br/>key='source_path' = abspath(source)"]
        CUST_ACQ["case.db: custody_events<br/>EVIDENCE_ACQUIRED"]
        VFS["core/ingest.py: get_vfs(source_path)<br/>DirectoryVFS | ArchiveVFS | TskVFS"]
    end

    EVID -->|"path verified (os.path.exists)"| MAIN_ING
    MAIN_ING -->|"stores path only"| META
    MAIN_ING -->|"logs chain event"| CUST_ACQ
    META -->|"resolved at scan / plugin / export / verify"| VFS
    EVID -.->|"read-only streaming via VFS"| VFS

    %% ── 3. BASELINE & PARSING ──
    subgraph DB["3. Case Database (case.db)"]
        BASE["baseline_files<br/>(path, size, mtime, sha256)"]
        ARTS["derived_artifacts<br/>(source_path, sha256, plugin_name, ...)"]
        CUST["custody_events + _custody_ledger.jsonl<br/>(prev_event_hash -> this_event_hash)"]
        PLUG["plugin_runs<br/>(plugin_name, plugin_source_hash)"]
    end

    VFS -->|"core/baseline.py: create_baseline()"| BASE
    VFS -->|"core/plugin_engine.py: run_all(vfs)"| ARTS
    BASE -->|"BASELINE_COMPLETE"| CUST
    PLUG -->|"parser_version_manifest"| SEAL

    %% ── 4. EXPORT & PACKAGING ──
    subgraph EXPORT["4. Export Pipeline (core/export.py: ExportManager.create_bundle)"]
        TOCTOU["TOCTOU Guard: _build_evidence_hash_report()<br/>Re-walks VFS & checks paths == baseline_files"]
        EM["evidence_manifest.json<br/>(5 hashes: SHA-256/512/384/1, MD5<br/>+ size_bytes + mtime)"]
        README["README_EVIDENCE.md<br/>(human-readable 5-hash table)"]
        PAYLOAD["_write_evidence_payload()<br/>Validates relative POSIX path<br/>Re-hashes while streaming to ZIP64"]
        SEAL["seal.json + seal.json.sig<br/>evidence_root = Merkle(baseline_files)<br/>system_root = Merkle(artifact_root, log_root)"]
        MAN["manifest.json + manifest.json.sig<br/>SHA-256 of top-level bundle files<br/>+ evidence_payload_included flag<br/>+ evidence_file_count"]
    end

    VFS --> TOCTOU
    BASE -->|"expected path, size, sha256"| TOCTOU
    TOCTOU -->|"mismatch -> TOCTOU_TAMPER_DETECTED (exit 10)"| CUST
    TOCTOU -->|"writes inventory"| EM
    TOCTOU -->|"writes human table"| README
    VFS -->|"streams original bytes"| PAYLOAD
    EM -->|"expected size & 5 hashes per file"| PAYLOAD

    BASE -->|"evidence_root + baseline_file_count"| SEAL
    ARTS -->|"artifact_root + artifact_count"| SEAL
    CUST -->|"log_root + log_entry_count"| SEAL
    EM -->|"SHA-256 entry"| MAN
    README -->|"SHA-256 entry"| MAN
    SEAL -->|"SHA-256 entry"| MAN

    %% ── 5. EXPORTED ZIP BUNDLE ──
    subgraph ZIP["5. Exported Bundle (<case_id>_xtractr_bundle_<ts>.zip)"]
        ZIP_EV["evidence/&lt;relative_path&gt;<br/>(only if include_evidence=True)"]
        ZIP_META["evidence_manifest.json<br/>README_EVIDENCE.md"]
        ZIP_MAN["manifest.json + manifest.json.sig"]
        ZIP_SEAL["seal.json + seal.json.sig (+ seal_tsa.tsr)"]
        ZIP_DB["case.db + case.db.sig<br/>report.html + report.html.sig<br/>correlation.json + .sig<br/>timeline.json/csv<br/>*_custody_ledger.jsonl + .sig<br/>investigator.pub (+ .crt)"]
    end

    PAYLOAD -->|"arcname = 'evidence/' + posix_path"| ZIP_EV
    EM --> ZIP_META
    README --> ZIP_META
    MAN --> ZIP_MAN
    SEAL --> ZIP_SEAL
    DB --> ZIP_DB

    %% ── 6. VERIFICATION ──
    subgraph VERIFY["6. Verification (CLI)"]
        V_CLI["xtractr_verify.py verify &lt;dir&gt; | verify-bundle &lt;zip&gt;"]
    end

    ZIP_MAN -->|"1. Verify manifest.json.sig"| V_CLI
    ZIP_META -->|"2. Check evidence_manifest.json SHA-256"| V_CLI
    ZIP_EV -->|"3. Join case_dir/evidence/&lt;path&gt;<br/>Verify size + all 5 hashes"| V_CLI
    ZIP_SEAL -->|"4. Recompute evidence_root<br/>from baseline_files"| V_CLI

```

#### How Each Link Works

| Link | Where It Lives | How It Connects |
|---|---|---|
| **Source → Case** | `main.py` ([L111-L119](main.py#L111-L119)) | Only stores `os.path.abspath(source)` in `case_metadata.source_path` and logs `EVIDENCE_ACQUIRED`. Files are **not** copied into the case directory. |
| **Case → VFS** | `core/ingest.py` ([L12-L37](core/ingest.py#L12-L37)) | `get_vfs()` dispatches `source_path` to `DirectoryVFS`, `ArchiveVFS`, or `TskVFS` for read-only traversal. |
| **VFS → DB Baseline** | `core/baseline.py` ([L10-L52](core/baseline.py#L10-L52)), `core/database.py` ([L36-L43](core/database.py#L36-L43)) | Hashes every file via VFS (`sha256`, `size`, `mtime`) and records it in `baseline_files`. |
| **Baseline → Seal** | `core/export.py` ([L61-L65](core/export.py#L61-L65), [L135](core/export.py#L135)) | Computes `evidence_root` (Merkle root of sorted `baseline_files` rows) and signs it inside `seal.json`. |
| **VFS → `evidence_manifest.json` & `README_EVIDENCE.md`** | `core/export.py` ([L275-L355](core/export.py#L275-L355)) | Re-walks VFS, enforces exact path/size/SHA-256 match against `baseline_files` (TOCTOU guard), writes 5 hashes per file (`sha256`, `sha512`, `sha384`, `sha1`, `md5`). |
| **VFS → ZIP `evidence/`** | `core/export.py` ([L357-L398](core/export.py#L357-L398)) | Validates each path is a safe relative POSIX path (blocks `..`, absolute paths, drive letters, duplicates), then streams files into `evidence/<path>` inside the ZIP while re-verifying size and all 5 hashes. |
| **ZIP `evidence/` → `manifest.json`** | `core/export.py` ([L220-L246](core/export.py#L220-L246)) | `manifest.json` does **not** list individual `evidence/*` files directly. Instead, it hashes `evidence_manifest.json`, sets `evidence_payload_included`, and records `evidence_file_count`. Signing `manifest.json` transitively authenticates the entire `evidence/` payload. |
| **Verification → `evidence/`** | `xtractr_verify.py` ([L1243-L1283](xtractr_verify.py#L1243-L1283)) | Verifies `manifest.json.sig` → `evidence_manifest.json` → every `evidence/<path>` file (size + 5 hashes). |

> **Note:** In `core/export.py`, line 43 stores the return value of `_build_evidence_hash_report()` in `evidence_report`, while lines 224 and 245 reference `evidence_manifest` (which is undefined in `create_bundle()`). That causes a `NameError` at export time unless renamed to `evidence_report`.

---

### 2. Complete File & Signature Integrity Graph

**Sources:** `core/export.py` (`create_bundle`), `xtractr_verify.py` (`verify_merkle_seal`, `main`)

```mermaid
flowchart TD
    %% ── TRUST ANCHOR ──
    subgraph TRUST["Trust Anchor (Signing Key & Identity)"]
        OOB["Out-of-Band Fingerprint Pin<br/>(--expect-fingerprint)"]
        PUB["investigator.pub<br/>(Ed25519 Public Key)"]
        CRT["investigator.crt<br/>(Optional X.509 Cert)"]
    end

    OOB -->|"must match SHA-256 fingerprint"| PUB
    CRT -.->|"optional pubkey extraction"| PUB

    %% ── LAYER 1: MANIFEST ──
    subgraph L1["Layer 1: Bundle Manifest (Outer Envelope)"]
        MAN["manifest.json<br/>SHA-256 map of every top-level file<br/>+ evidence_payload_included<br/>+ evidence_file_count"]
        MAN_SIG["manifest.json.sig<br/>(hex Ed25519 sig over raw manifest.json)"]
    end

    PUB -->|"1. verifies"| MAN_SIG
    MAN_SIG -->|"authenticates"| MAN

    %% ── LAYER 2: DETACHED .SIG FILES ──
    subgraph L2["Layer 2: Detached Artifact Signatures (.sig = hex Ed25519)"]
        REP["report.html"]
        REP_SIG["report.html.sig"]
        CORR["correlation.json<br/>(if present)"]
        CORR_SIG["correlation.json.sig"]
        DB["case.db"]
        DB_SIG["case.db.sig"]
        SEAL["seal.json<br/>(also has embedded base64 'signature')"]
        SEAL_SIG["seal.json.sig"]
        JSONL["&lt;case&gt;_custody_ledger.jsonl"]
        JSONL_SIG["&lt;case&gt;_custody_ledger.jsonl.sig"]
    end

    MAN -->|"SHA-256"| REP & REP_SIG & CORR & CORR_SIG & DB & DB_SIG & SEAL & SEAL_SIG & JSONL & JSONL_SIG
    PUB -->|"2. verifies"| REP_SIG & CORR_SIG & DB_SIG & SEAL_SIG
    REP_SIG -->|"authenticates"| REP
    CORR_SIG -->|"authenticates"| CORR
    DB_SIG -->|"authenticates"| DB
    SEAL_SIG -->|"authenticates"| SEAL
    JSONL_SIG -.->|"created & hashed in manifest<br/>(not checked in SIGNED_ARTIFACTS)"| JSONL

    %% ── LAYER 3: SEAL & MERKLE ROOTS ──
    subgraph L3["Layer 3: Cryptographic Seal & Database Integrity"]
        S_ART["seal.artifact_root<br/>+ artifact_count"]
        S_LOG["seal.log_root<br/>+ log_entry_count"]
        S_SYS["seal.system_root<br/>= Merkle(artifact_root, log_root)"]
        S_EV["seal.evidence_root<br/>+ baseline_file_count"]
        S_BLD["seal.build_hash<br/>= SHA256(parser_version_manifest)"]
        S_FP["seal.investigator_fingerprint"]

        T_ART["case.db: derived_artifacts"]
        T_LOG["case.db: custody_events<br/>(GENESIS -> prev_event_hash chain)"]
        T_BASE["case.db: baseline_files<br/>(path, size, mtime, sha256)"]
        T_PLUG["case.db: plugin_runs"]
    end

    PUB -->|"3. verifies embedded b64 'signature'"| SEAL
    SEAL --> S_ART & S_LOG & S_SYS & S_EV & S_BLD & S_FP
    PUB -->|"matches"| S_FP
    T_ART -->|"recomputed Merkle root"| S_ART
    T_LOG -->|"recomputed Merkle root"| S_LOG
    T_LOG <-->|"field-by-field cross-check"| JSONL
    S_ART & S_LOG --> S_SYS
    T_BASE -->|"recomputed Merkle root"| S_EV
    T_PLUG -.->|"recorded in seal"| S_BLD

    %% ── LAYER 4: EVIDENCE & UNLISTED/SUPPORTING FILES ──
    subgraph L4["Layer 4: Evidence Payload & Supporting Deliverables"]
        EV_MAN["evidence_manifest.json<br/>(5 hashes per file: SHA-256/512/384/1, MD5<br/>+ size_bytes + mtime)"]
        EV_README["README_EVIDENCE.md<br/>(human-readable hash table)"]
        EV_FILES["evidence/&lt;relative_path&gt;<br/>(original bytes, if include_evidence=True)"]
        TL_J["timeline.json"]
        TL_C["timeline.csv"]
        TSA["seal_tsa.tsr<br/>(RFC 3161 token, if present)"]
    end

    MAN -->|"SHA-256"| EV_MAN & EV_README & TL_J & TL_C & TSA
    EV_MAN -->|"4. size + all 5 hashes per file"| EV_FILES
    T_BASE -.->|"TOCTOU guard at export time"| EV_MAN
    SEAL -.->|"TSA request over canonical seal.json"| TSA
```

#### Complete Inventory of Every File in the Bundle & How It Is Verified

| File | Signature / Hash Link | Encoding / Algorithm | Verified By |
|---|---|---|---|
| `investigator.pub` | Out-of-band fingerprint pin (`--expect-fingerprint`) | PEM Ed25519 public key | `xtractr_verify.py` (must match `seal.investigator_fingerprint`) |
| `investigator.crt` | Optional X.509 cert (contains public key) | PEM | `xtractr_verify.py` (auto-detected if `.pub` missing) |
| `manifest.json` | Signed by `manifest.json.sig` | Canonical JSON | `xtractr_verify.py` |
| `manifest.json.sig` | Detached signature over `manifest.json` | Hex Ed25519 | `xtractr_verify.py` |
| `report.html` | `report.html.sig` **+** `manifest.json` | SHA-256 + Hex Ed25519 | `xtractr_verify.py` (`SIGNED_ARTIFACTS`) & `manifest.json` |
| `report.html.sig` | Detached signature over `report.html` **+** `manifest.json` | Hex Ed25519 | `xtractr_verify.py` & `manifest.json` |
| `correlation.json` | `correlation.json.sig` **+** `manifest.json` | SHA-256 + Hex Ed25519 | `xtractr_verify.py` (`SIGNED_ARTIFACTS`) & `manifest.json` |
| `correlation.json.sig` | Detached signature over `correlation.json` **+** `manifest.json` | Hex Ed25519 | `xtractr_verify.py` & `manifest.json` |
| `case.db` | `case.db.sig` **+** `manifest.json` **+** `PRAGMA integrity_check` **+** 3 Merkle roots in `seal.json` | SHA-256 + Hex Ed25519 + Merkle | `xtractr_verify.py` |
| `case.db.sig` | Detached signature over `case.db` **+** `manifest.json` | Hex Ed25519 | `xtractr_verify.py` & `manifest.json` |
| `seal.json` | **Double-signed:** embedded `"signature"` field **+** `seal.json.sig` **+** `manifest.json` | Base64 Ed25519 (embedded) + Hex Ed25519 (`.sig`) | `xtractr_verify.py` |
| `seal.json.sig` | Detached signature over `seal.json` **+** `manifest.json` | Hex Ed25519 | `xtractr_verify.py` & `manifest.json` |
| `<case>_custody_ledger.jsonl` | `manifest.json` **+** field-by-field match with `case.db: custody_events` | SHA-256 + chained hashes | `xtractr_verify.py` (`verify_jsonl_ledger`) |
| `<case>_custody_ledger.jsonl.sig` | Created & hashed in `manifest.json` | Hex Ed25519 | Hashed via `manifest.json` (omitted from `SIGNED_ARTIFACTS` loop in `xtractr_verify.py`) |
| `evidence_manifest.json` | `manifest.json` | SHA-256 (file itself) | `xtractr_verify.py` |
| `evidence/<relative_path>` | Verified against `evidence_manifest.json` (size + all 5 hashes) | SHA-256, SHA-512, SHA-384, SHA-1, MD5 | `xtractr_verify.py` |
| `README_EVIDENCE.md` | `manifest.json` | SHA-256 | `manifest.json` check |
| `timeline.json`, `timeline.csv` | `manifest.json` | SHA-256 | `manifest.json` check |
| `seal_tsa.tsr` | `manifest.json` (optional RFC 3161 token bound to canonical `seal.json`) | DER | Presence/size warning only (no full RFC 3161 validation yet) |

---

### 3. Step-by-Step Verification Flowchart

**Sources:** `xtractr_verify.py`

```mermaid
flowchart TD
    START(["Start Verification<br/>xtractr_verify.py verify &lt;dir&gt; | verify-bundle &lt;zip&gt;"])

    %% ── KEY RESOLUTION ──
    S0["Step 0: Resolve Public Key<br/>1. --cert (extract from X.509)<br/>2. --pub-key<br/>3. Auto-detect investigator.pub / keys/investigator.pub<br/>4. Auto-detect investigator.crt / keys/investigator.crt"]
    FAIL_KEY(["FAIL — Exit 1<br/>No public key / cert found"])

    %% ── EXISTENCE & SQLITE ──
    S1["Step 1: Essential Files Check<br/>case.db &amp; seal.json must exist"]
    FAIL_MISS(["FAIL — Exit 1<br/>Missing critical file"])

    S2["Step 2: SQLite Physical Integrity<br/>PRAGMA integrity_check == 'ok'"]
    FAIL_DB(["FAIL — Exit 1<br/>Database corruption"])

    %% ── SIGNER PIN ──
    S3{"Step 3: Out-of-Band Signer Pin<br/>--expect-fingerprint provided?"}
    S3_CHECK{"Matches SHA-256 fingerprint<br/>of investigator.pub?"}
    S3_ALLOW{"--allow-unpinned<br/>explicitly set?"}
    FAIL_PIN(["FAIL — Exit 11<br/>Signature / identity unverified"])
    PIN_OK["signer_authenticated = True"]
    PIN_WARN["signer_authenticated = False<br/>(WARN: unauthenticated)"]

    %% ── MANIFEST & EVIDENCE ──
    S4["Step 4: Manifest &amp; Bundle Content<br/>(if manifest.json + .sig exist)<br/>1. Verify manifest.json.sig (hex Ed25519)<br/>2. SHA-256 check every listed file"]
    FAIL_MSIG(["FAIL — Exit 11<br/>Manifest signature invalid"])
    FAIL_MHASH(["FAIL — Exit 10<br/>Missing file or hash mismatch"])

    S4B{"evidence_payload_included<br/>== true?"}
    S4_EV["Step 4b: Evidence Payload Check<br/>Read evidence_manifest.json<br/>Validate safe relative paths (no .. / abs / drive)<br/>Stream evidence/&lt;path&gt; -> verify size +<br/>SHA-256, SHA-512, SHA-384, SHA-1, MD5"]
    FAIL_EV(["FAIL — Exit 10<br/>Missing / unsafe / hash mismatch"])
    EV_SKIP["WARN: Payload not included<br/>(inventory only)"]

    %% ── ARTIFACT SIGS ──
    S5["Step 5: Detached .sig Verification<br/>Loop SIGNED_ARTIFACTS:<br/>case.db, seal.json, report.html, correlation.json<br/>Verify &lt;file&gt;.sig (hex Ed25519)"]
    FAIL_ASIG(["FAIL — Exit 11<br/>Invalid artifact signature"])

    %% ── LEDGER & JSONL ──
    S6["Step 6: Custody Hash Chain (SQLite)<br/>Verify GENESIS -> prev_event_hash -> this_event_hash<br/>across all rows in custody_events"]
    FAIL_LED(["FAIL — Exit 10<br/>Broken ledger link"])

    S7["Step 7: JSONL Ledger Cross-Check<br/>Compare every field of &lt;case&gt;_custody_ledger.jsonl<br/>against case.db: custody_events"]
    FAIL_JSONL(["FAIL — Exit 14<br/>JSONL mismatch"])

    %% ── MERKLE SEAL ──
    S8["Step 8: Full Merkle Seal Verification (verify_merkle_seal)<br/>a. schema_version &amp; algorithm == SHA256<br/>b. Recompute artifact_root from derived_artifacts<br/>c. Recompute log_root from custody_events<br/>d. Recompute system_root = SHA256(artifact_root || log_root)<br/>e. Recompute evidence_root from baseline_files<br/>f. Cross-check artifact/log/baseline counts<br/>g. Match seal.investigator_fingerprint vs pubkey<br/>h. Recompute build_hash from parser_version_manifest<br/>i. Verify embedded base64 Ed25519 signature in seal.json"]
    FAIL_SEAL(["FAIL — Exit 10 / 11 / 12 / 13<br/>Merkle / Sig / Schema / Version drift"])

    %% ── TSA ──
    S9["Step 9: TSA Token Check (Informational)<br/>Check seal_tsa.tsr presence &amp; size<br/>(WARN: RFC 3161 chain not yet validated)"]

    %% ── VERDICT ──
    FINAL{"signer_authenticated<br/>== True?"}
    OK_V(["VERIFIED — Exit 0 (GREEN)<br/>Integrity passed &amp; signer pinned"])
    OK_IC(["INTERNALLY CONSISTENT;<br/>SIGNER UNAUTHENTICATED — Exit 0 (YELLOW)"])

    %% ── EDGES ──
    START --> S0
    S0 -->|"missing"| FAIL_KEY
    S0 -->|"found"| S1
    S1 -->|"missing"| FAIL_MISS
    S1 -->|"ok"| S2
    S2 -->|"corrupt"| FAIL_DB
    S2 -->|"ok"| S3

    S3 -->|"yes"| S3_CHECK
    S3_CHECK -->|"no"| FAIL_PIN
    S3_CHECK -->|"yes"| PIN_OK
    S3 -->|"no"| S3_ALLOW
    S3_ALLOW -->|"no"| FAIL_PIN
    S3_ALLOW -->|"yes"| PIN_WARN

    PIN_OK & PIN_WARN --> S4
    S4 -->|"bad sig"| FAIL_MSIG
    S4 -->|"bad hash"| FAIL_MHASH
    S4 -->|"ok"| S4B

    S4B -->|"yes"| S4_EV
    S4_EV -->|"mismatch"| FAIL_EV
    S4_EV -->|"ok"| S5
    S4B -->|"no"| EV_SKIP
    EV_SKIP --> S5

    S5 -->|"bad sig"| FAIL_ASIG
    S5 -->|"ok"| S6
    S6 -->|"broken"| FAIL_LED
    S6 -->|"ok"| S7
    S7 -->|"mismatch"| FAIL_JSONL
    S7 -->|"ok"| S8
    S8 -->|"mismatch"| FAIL_SEAL
    S8 -->|"ok"| S9
    S9 --> FINAL
    FINAL -->|"yes"| OK_V
    FINAL -->|"no"| OK_IC
```

#### Exit Codes (`xtractr_verify.py`)

| Code | Constant | Meaning |
|---:|---|---|
| `0` | `EXIT_OK` | All checks passed (`VERIFIED` if pinned, `INTERNALLY CONSISTENT; SIGNER UNAUTHENTICATED` if `--allow-unpinned`). |
| `1` | `EXIT_GENERAL` | Missing required files, missing public key/cert, or SQLite corruption. |
| `10` | `EXIT_MERKLE_MISMATCH` | Manifest file hash mismatch, evidence payload mismatch, broken ledger chain, or Merkle root / count mismatch. |
| `11` | `EXIT_SIGNATURE_INVALID` | Fingerprint pin mismatch, unpinned signer without `--allow-unpinned`, or invalid Ed25519 signature (manifest, artifact `.sig`, or `seal.json`). |
| `12` | `EXIT_SCHEMA_MISMATCH` | Missing/incompatible `schema_version` in `seal.json`. |
| `13` | `EXIT_VERSION_DRIFT` | `build_hash` does not match `SHA256(parser_version_manifest)`. |
| `14` | `EXIT_JSONL_MISMATCH` | `*_custody_ledger.jsonl` differs from `case.db: custody_events`. |

#### CLI Verification Modes
- **`verify <case_dir>`**: Checks the extracted case directory on disk (reads `evidence/<path>` directly from disk).
- **`verify-bundle <file.zip>`**: Does **not** extract the whole archive into a case folder; copies only `case.db`, `seal.json`, public key, and optional custody ledger to a temp directory, and streams/hashes all other ZIP members in place (with a 64 GiB uncompressed cap).

---

### 4. Key Lifecycle & Cryptographic Identity Graph

**Sources:** `core/crypto.py`, `core/export.py`, `xtractr_verify.py`

```mermaid
flowchart TD
    PASS["Passphrase<br/>(XTRACTR_PASSPHRASE or getpass prompt)"]
    GEN["IdentityManager._generate_keys()<br/>ed25519.Ed25519PrivateKey.generate()"]
    PRIV["keys/investigator.pem<br/>PKCS8 PEM + BestAvailableEncryption<br/>chmod 0600"]
    PUB["keys/investigator.pub<br/>SubjectPublicKeyInfo PEM"]
    CERT["keys/investigator.crt<br/>Self-signed X.509 (5-yr validity)<br/>O=XtractR Forensic Lab, CN=Forensic Investigator, C=IN"]
    LEGACY["Legacy unencrypted key fallback<br/>(auto re-encrypted with passphrase)"]

    subgraph SIGN["Signing Operations (ExportManager)"]
        S_SEAL["seal.json embedded 'signature'<br/>(Base64 Ed25519 over canonical_json)"]
        S_DET["Detached .sig files (Hex Ed25519):<br/>seal.json.sig, case.db.sig, report.html.sig,<br/>correlation.json.sig, manifest.json.sig,<br/>*_custody_ledger.jsonl.sig"]
    end

    subgraph BUNDLE["Shipped in Export ZIP"]
        B_PUB["investigator.pub"]
        B_CRT["investigator.crt (if exists)"]
    end

    subgraph VERIFY["Verification Trust Anchor"]
        OOB["Out-of-Band Trusted Fingerprint<br/>(--expect-fingerprint)"]
        PIN_CHECK{"SHA-256 fingerprint match?"}
        V_TRUST["VERIFIED<br/>(signer authenticated)"]
        V_WARN["INTERNALLY CONSISTENT;<br/>SIGNER UNAUTHENTICATED"]
        V_FAIL["FAIL — Exit 11"]
    end

    PASS --> GEN
    GEN --> PRIV
    GEN --> PUB
    GEN --> CERT
    PRIV -->|"load_or_generate_keys()"| LEGACY
    LEGACY -->|"re-saves encrypted"| PRIV

    PRIV -->|"sign_data()"| S_SEAL
    PRIV -->|"sign_data()"| S_DET
    PUB -->|"copied on export"| B_PUB
    CERT -->|"copied on export"| B_CRT

    B_PUB --> PIN_CHECK
    B_CRT -.->|"optional pubkey extraction"| PIN_CHECK
    OOB --> PIN_CHECK
    PIN_CHECK -->|"match"| V_TRUST
    PIN_CHECK -->|"no pin + --allow-unpinned"| V_WARN
    PIN_CHECK -->|"mismatch or no pin"| V_FAIL
```

---

### 5. Chain-of-Custody Event Graph (Dual SQLite + JSONL Ledger)

**Sources:** `core/database.py`, `core/environment.py`, `main.py`, `core/export.py`

```mermaid
flowchart LR
    G["GENESIS_HASH_0000...0000"]

    E1["CASE_INIT<br/>(actor: USER)"]
    E2["ENVIRONMENT_HASH<br/>Merkle root of core/*.py &amp; plugins/*.py<br/>(actor: SYSTEM)"]
    E3["EVIDENCE_ACQUIRED<br/>source_path recorded<br/>(actor: SYSTEM)"]
    E4["BASELINE_COMPLETE<br/>(or BASELINE_ERROR)<br/>N files, total bytes"]
    E5["Plugin Run Events<br/>(success / errors logged)"]
    E6["PROCESSING_COMPLETE<br/>Timeline &amp; Correlation done"]
    E7["REPORT_GENERATED<br/>HTML report created"]
    E8["TOCTOU_VERIFIED<br/>(or TOCTOU_TAMPER_DETECTED -> Exit 10)"]
    E9["SEAL_INIT<br/>Last legal custody event"]
    STOP["NO EVENTS AFTER SEAL<br/>(would break seal.log_root)"]

    G -->|"prev_event_hash"| E1
    E1 -->|"this_event_hash"| E2
    E2 -->|"this_event_hash"| E3
    E3 -->|"this_event_hash"| E4
    E4 -->|"this_event_hash"| E5
    E5 -->|"this_event_hash"| E6
    E6 -->|"this_event_hash"| E7
    E7 -->|"this_event_hash"| E8
    E8 -->|"this_event_hash"| E9
    E9 -.->|"frozen &amp; Merkle-rooted"| STOP

    subgraph STORAGE["Dual Storage (Every log_event() writes both)"]
        SQL["case.db: custody_events<br/>SHA256(ts|action|details|source_hash|prev_hash|actor)"]
        JSONL["&lt;case&gt;_custody_ledger.jsonl<br/>Append-only twin"]
    end

    E1 & E2 & E3 & E4 & E5 & E6 & E7 & E8 & E9 --> SQL
    E1 & E2 & E3 & E4 & E5 & E6 & E7 & E8 & E9 --> JSONL
    SQL <-->|"field-by-field cross-check<br/>(Exit 14 on mismatch)"| JSONL
```

---

### 6. TOCTOU & Tamper Detection Attack-Path Graph

**Sources:** `core/baseline.py`, `core/plugin_engine.py`, `core/export.py`, `xtractr_verify.py`

```mermaid
flowchart TD
    %% ── ATTACKS ──
    A1["Attack: Modify / add / delete<br/>evidence file before export"]
    A2["Attack: Modify plugin .py file<br/>between discovery and execution"]
    A3["Attack: Tamper with evidence/&lt;path&gt;<br/>inside exported ZIP"]
    A4["Attack: Path traversal (../ or abs)<br/>in evidence_manifest.json"]
    A5["Attack: Sneak unlisted extra file<br/>into exported ZIP"]
    A6["Attack: Edit report.html / case.db /<br/>correlation.json / seal.json"]
    A7["Attack: Delete / reorder row in<br/>custody_events or edit JSONL"]
    A8["Attack: Replace ALL files AND<br/>investigator.pub with attacker key"]
    A9["Gap: Modify *_custody_ledger.jsonl.sig<br/>only (without changing JSONL)"]
    A10["Gap: Replace / forge seal_tsa.tsr<br/>or alter OS clock"]

    %% ── GUARDS ──
    G1["Caught by Export TOCTOU Guard<br/>_build_evidence_hash_report() -> Exit 10"]
    G2["Caught by Child Process Hash Check<br/>_run_plugin_isolated() -> status='TAMPERED'"]
    G3["Caught by 5-Hash Payload Check<br/>evidence_manifest.json -> Exit 10"]
    G4["Caught by PurePosixPath / Segment Check<br/>export.py &amp; xtractr_verify.py -> Exit 10"]
    G5["Caught by verify-bundle Extra-Entry Check<br/>(manifest + expected evidence set)"]
    G6["Caught by manifest.json + Detached .sig<br/>+ Merkle Roots -> Exit 10 / 11"]
    G7["Caught by Hash Chain + JSONL Cross-Check<br/>+ log_root -> Exit 10 / 14"]
    G8["Caught by Out-of-Band Fingerprint Pin<br/>--expect-fingerprint -> Exit 11"]
    G9["Caught by manifest.json SHA-256,<br/>NOT checked directly in SIGNED_ARTIFACTS"]
    G10["NOT caught (WARNING only:<br/>RFC 3161 chain not validated)"]

    A1 --> G1
    A2 --> G2
    A3 --> G3
    A4 --> G4
    A5 --> G5
    A6 --> G6
    A7 --> G7
    A8 --> G8
    A9 -.-> G9
    A10 -.-> G10
```

> **Known code bug noted during inspection:** In `core/export.py`, line 43 assigns `evidence_report = self._build_evidence_hash_report(...)`, while lines 224 and 245 reference `evidence_manifest` (undefined inside `create_bundle()`), causing a `NameError` at export time until aligned to `evidence_report`.

---

### 7. Plugin Execution & Derived Artifact Lineage Graph

**Sources:** `core/plugin_engine.py`, `core/artifact_validator.py`, `plugins/*.py`

```mermaid
flowchart TD
    VFS["VFS (from source_path)<br/>Reconstructed per child process"]
    DISC["Sorted Plugin Discovery<br/>(INV-002 deterministic order)<br/>+ SHA-256 source hash"]

    subgraph PLUGINS["13 Forensic Plugins (Isolated Child Process)"]
        P_MSG["Messaging:<br/>whatsapp_detector, whatsapp_parser,<br/>telegram_parser, sms_parser,<br/>instagram_parser, email_parser"]
        P_DEV["Device &amp; User:<br/>calllog_parser, contacts_parser,<br/>accounts_parser, installed_apps_parser"]
        P_ACT["Activity &amp; Media:<br/>chrome_history_parser,<br/>location_parser, media_scanner"]
    end

    subgraph LIMITS["Defense-in-Depth Sandbox (Child Process)"]
        L_HASH["TOCTOU re-hash plugin .py<br/>before import"]
        L_RES["Unix setrlimit:<br/>512 MB RAM | 30s CPU | 45s wall"]
        L_CAP["Output caps:<br/>100,000 artifacts | 100 MB JSON"]
    end

    VAL["artifact_validator.py<br/>validate_artifact_batch() (INV-004)"]
    DB_ART["case.db: derived_artifacts<br/>(execution_id, artifact_type, source_path,<br/>output_path, sha256, plugin_name, version, actor)"]
    DB_RUN["case.db: plugin_runs<br/>(plugin_name, plugin_source_hash,<br/>status, artifacts_count, error_msg)"]
    MERKLE_A["seal.artifact_root<br/>+ artifact_count"]
    MERKLE_B["seal.build_hash<br/>= SHA256(parser_version_manifest)"]

    DISC --> LIMITS
    VFS --> P_MSG & P_DEV & P_ACT
    LIMITS --> P_MSG & P_DEV & P_ACT
    P_MSG & P_DEV & P_ACT --> VAL
    VAL --> DB_ART
    DISC --> DB_RUN
    DB_ART --> MERKLE_A
    DB_RUN --> MERKLE_B
```

---

### 8. Timeline → Correlation → Report Data Flow Graph

**Sources:** `core/timeline.py`, `core/correlation.py`, `core/reporting/generator.py`, `core/reporting/template.py`

```mermaid
flowchart LR
    DA["case.db: derived_artifacts"]

    subgraph TL["TimelineEngine (core/timeline.py)"]
        TL_SORT["Deterministic sort (INV-002):<br/>(timestamp, type, source, actor)<br/>JSON parsed safely (no eval)"]
        TL_JSON["timeline.json"]
        TL_CSV["timeline.csv<br/>(details truncated to 500 chars)"]
    end

    subgraph CORR["CorrelationEngine (core/correlation.py)"]
        C_ACT["top_actors<br/>(SMS / CALL_LOG / CONTACT != DEVICE)"]
        C_HM["activity_heatmap<br/>(24-hour UTC distribution)"]
        C_GAP["suspicious_gaps<br/>(inactivity > 6 hours)"]
        C_JSON["correlation.json<br/>+ correlation.json.sig"]
    end

    subgraph REP["Report Generator (core/reporting/)"]
        R_HTML["report.html<br/>+ report.html.sig<br/>(embeds ledger, artifacts, summary)"]
    end

    MAN["manifest.json (SHA-256)"]

    DA --> TL_SORT
    TL_SORT --> TL_JSON & TL_CSV
    DA --> C_ACT & C_HM & C_GAP
    C_ACT & C_HM & C_GAP --> C_JSON
    DA & TL_JSON & C_JSON --> R_HTML
    TL_JSON & TL_CSV & C_JSON & R_HTML --> MAN
```

---

### 9. End-to-End Case Lifecycle State Machine

**Sources:** `main.py`

```mermaid
stateDiagram-v2
    [*] --> Initialized: init
    Initialized --> EvidenceLinked: ingest
    EvidenceLinked --> Baselined: scan
    Baselined --> Parsed: run-plugins (isolated child procs)
    Parsed --> Processed: process (Timeline + Correlation)
    Processed --> Reported: report (HTML Report)
    Reported --> Exported: export / create_bundle()
    Exported --> Verified: xtractr_verify.py
    Exported --> Rollback: Exception during export (cleans temp sigs/zip)
    Rollback --> Reported: Re-try export safely

    note right of Initialized
        Creates keys/, case.db,
        logs CASE_INIT + ENVIRONMENT_HASH
    end note

    note right of EvidenceLinked
        Stores abspath in case_metadata.source_path
        (read-only, no copy made)
    end note

    note right of Exported
        DB sealed — NO db.log_event()
        allowed after create_bundle()
    end note
```

---

### 10. RFC 3161 Timestamping (TSA) & Failure Taxonomy Graph

**Sources:** `core/tsa.py`, `core/failure_taxonomy.py`, `main.py`

```mermaid
flowchart TD
    subgraph TSA["RFC 3161 External Time Anchor (core/tsa.py)"]
        SEAL_B["canonical_json(seal.json)"]
        SHA["SHA-256 digest -> ASN.1 DER TimeStampReq<br/>(OID 2.16.840.1.101.3.4.2.1, CertReq=TRUE)"]
        POST["HTTP POST -> XTRACTR_TSA_URL<br/>(default: https://freetsa.org/tsr, timeout 15s)"]
        TSR["seal_tsa.tsr saved &amp; packed in ZIP"]
        DEG["TSA_UNREACHABLE warning<br/>(non-fatal degraded mode: local time only)"]
    end

    SEAL_B --> SHA --> POST
    POST -->|"HTTP 200"| TSR
    POST -->|"error / non-200"| DEG

    subgraph FAIL["Failure Taxonomy (core/failure_taxonomy.py -> fail_hard())"]
        F1["VALIDATION_ERROR -> Exit 1 (ERROR)"]
        F2["RESOURCE_LIMIT (MemoryError) -> Exit 2 (ERROR)"]
        F3["TIMEOUT (TimeoutError) -> Exit 3 (ERROR)"]
        F4["PARSER_EXCEPTION -> Exit 4 (ERROR)"]
        F5["SCHEMA_DRIFT -> Exit 5 (WARNING)"]
        F6["CORRUPTED_INPUT (OSError/Decode) -> Exit 6 (ERROR)"]
        F10["MERKLE_MISMATCH -> Exit 10 (CRITICAL)"]
        F11["SIGNATURE_INVALID -> Exit 11 (CRITICAL)"]
        F13["VERSION_DRIFT -> Exit 13 (WARNING)"]
        F78["ENVIRONMENT_NONDETERMINISM -> Exit 78 (CRITICAL)"]
    end

    EXC["Unhandled Exception in main.py"] -->|"classify_exception()"| F1 & F2 & F3 & F4 & F6
```

---

### 11. Test Suite & Verification Parity Graph

**Sources:** `tests/test_*.py`, `xtractr_verify.py` (`self-test`), `core/integrity.py`

```mermaid
flowchart TD
    CORE["core/integrity.py<br/>canonical_json()<br/>compute_merkle_root()<br/>compute_system_root()<br/>hash_artifact()"]
    VER["xtractr_verify.py<br/>Independent duplicated implementations"]
    PARITY["xtractr_verify.py self-test<br/>self_test_integrity_parity()<br/>Asserts 100% identical outputs"]

    CORE --> PARITY
    VER --> PARITY

    subgraph TESTS["Automated Test Suite (tests/)"]
        T_CRYPTO["Crypto &amp; Keys:<br/>test_crypto.py<br/>test_key_encryption.py"]
        T_LEDGER["DB &amp; Custody Ledger:<br/>test_database.py<br/>test_jsonl_ledger.py"]
        T_SEC["Security &amp; Integrity:<br/>test_toctou.py<br/>test_mutation.py<br/>test_audit_remediation.py"]
        T_SYS["VFS, Determinism &amp; E2E:<br/>test_vfs.py<br/>test_determinism.py<br/>test_integration.py<br/>test_benchmark.py"]
    end

    T_CRYPTO -->|"validates signing &amp; PEM encryption"| CORE
    T_LEDGER -->|"validates SQLite + JSONL chain"| CORE
    T_SEC -->|"validates TOCTOU, tamper detection &amp; fixes"| VER
    T_SYS -->|"validates VFS backends, INV-002 &amp; full pipeline"| CORE
```
