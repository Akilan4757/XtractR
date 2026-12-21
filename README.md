<p align="center">
  <img src="https://img.shields.io/badge/XtractR-Forensic%20Platform-0d1117?style=for-the-badge&labelColor=161b22&color=58a6ff" alt="XtractR" />
</p>

<h1 align="center">XtractR</h1>

<p align="center">
  <strong>Digital Forensics Evidence Extraction Engine</strong><br/>
  <em>Cryptographically sealed CLI artifact extraction pipeline for Android devices</em>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/python-3.10+-3776AB?style=flat-square&logo=python&logoColor=white" />
  <img src="https://img.shields.io/badge/crypto-Ed25519-6C3483?style=flat-square" />
  <img src="https://img.shields.io/badge/integrity-Merkle%20Trees-1ABC9C?style=flat-square" />
  <img src="https://img.shields.io/badge/status-Research-yellow?style=flat-square" />
  <img src="https://img.shields.io/badge/platform-Linux-FCC624?style=flat-square&logo=linux&logoColor=black" />
</p>


## What is XtractR?

**XtractR** is a command-line forensic evidence extraction and analysis engine for Android device data. It processes device extractions through a cryptographically sealed pipeline — from raw artifact parsing to signed, Merkle-bound export bundles containing the case database, report, timeline, ledger, and signatures.

Every custody action is logged in a dual hash-chained ledger (`case.db` + `case_custody_ledger.jsonl`). Every evidence file in the linked source is baselined and checked for drift at export time. Every exported deliverable is hashed in `manifest.json` and signed with Ed25519 keys.

---

## Key Features

| Feature | Description |
|---|---|
| 🔗 **Merkle-Chained Custody Ledger** | Dual-ledger system (SQLite `custody_events` + `case_custody_ledger.jsonl`) with hash-linked event chains — editing a row breaks the chain, and the Ed25519 signature plus pinned fingerprint catch a recomputed chain |
| 🛡️ **Cryptographic Sealing** | Ed25519 digital signatures (embedded in `seal.json` + detached `.sig` files) and optional RFC 3161 timestamp request over finished `seal.json` bytes (token presence only — not validated by verifier) |
| 🗂️ **Virtual File System** | Read-only VFS abstraction supporting raw directories, ZIP/TAR archives, and E01/RAW disk images (when `pytsk3` is installed) |
| 🔌 **Process-Isolated Plugin Engine** | 13 forensic plugins run in separate processes; each plugin `.py` file is re-hashed in the parent process before execution |
| 🔒 **Fail-Closed TOCTOU Defense** | Pre-export check via `core.baseline.check_drift()` aborts (exit `10`) on modified, missing, or newly added files, missing `source_path`, unopenable VFS, or any `BASELINE_ERROR` |
| ✅ **Independent Verifier** | Standalone `xtractr_verify.py` verifies signer pinning (`--expect-fingerprint` or `--allow-unpinned`), required files/signatures, unlisted files, ledger/JSONL parity, and Merkle roots |
| 📊 **Self-Contained HTML Report** | Multi-tab forensic report generated directly from `case.db` |

---

## Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                     XtractR Forensic Pipeline                   │
├─────────────────────────────────────────────────────────────────┤
│                                                                 │
│  main.py ─── CLI Entry Point                                    │
│     │                                                           │
│     ├── init ──────► Identity (Ed25519, prints SHA-256 fp)      │
│     │                  + case.db + ENVIRONMENT_HASH             │
│     ├── ingest ────► Store abspath(source_path) in case.db      │
│     ├── scan ──────► VFS Walk → SHA-256 Baseline                │
│     ├── run-plugins► Process-Isolated Plugin Execution (13)     │
│     │                  ├── accounts_parser                      │
│     │                  ├── calllog_parser                       │
│     │                  ├── chrome_history_parser                │
│     │                  ├── contacts_parser                      │
│     │                  ├── email_parser                         │
│     │                  ├── instagram_parser                     │
│     │                  ├── installed_apps_parser                │
│     │                  ├── location_parser                      │
│     │                  ├── media_scanner (EXIF + metadata)      │
│     │                  ├── sms_parser                           │
│     │                  ├── telegram_parser                      │
│     │                  ├── whatsapp_detector                    │
│     │                  └── whatsapp_parser                      │
│     ├── process ───► timeline.json / timeline.csv               │
│     │                  + CorrelationEngine (in-memory only)     │
│     ├── report ────► report.html (queries case.db directly)     │
│     └── export ────► Fail-Closed Drift Check → TSA_REQUESTED    │
│                        → Merkle Roots → seal.json → TSA request │
│                        → Detached .sig Files → manifest.json    │
│                        → ZIP Bundle (no raw evidence payload)   │
│                                                                 │
│  xtractr_verify.py ─── Independent Post-Export Verifier         │
│     ├── Signer Pinning (--expect-fingerprint / --allow-unpinned)│
│     ├── Required Files & Detached .sig Checks                   │
│     ├── Manifest SHA-256 & Unlisted File Rejection              │
│     ├── Dual Ledger Consistency (SQLite ↔ JSONL)                │
│     ├── Merkle Root, Count, Build Hash & Seal Sig Verification  │
│     └── TSA Token Presence Notice (not cryptographically checked)│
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
├── Dockerfile                  # Container build (ENTRYPOINT: python main.py)
├── Makefile                    # Test & Docker automation
├── requirements.txt            # Python dependencies
├── requirements-lock.txt       # Pinned dependencies for Docker
├── .env.forensic               # Deterministic execution environment
│
├── core/                       # Engine core
│   ├── crypto.py               # Ed25519 key management, X.509 cert & signing
│   ├── database.py             # SQLite case database + dual JSONL ledger
│   ├── baseline.py             # Evidence file hashing & drift detection
│   ├── plugin_engine.py        # Process-isolated plugin orchestrator
│   ├── artifact_validator.py   # Artifact schema validation
│   ├── export.py               # Bundle creation, TOCTOU check & sealing
│   ├── integrity.py            # Canonical JSON & Merkle tree computation
│   ├── timeline.py             # Deterministic timeline builder
│   ├── correlation.py          # In-memory correlation engine
│   ├── ingest.py               # VFS factory (Dir / ZIP-TAR / TSK)
│   ├── environment.py          # Measured boot source Merkle root
│   ├── time_provider.py        # UTC timestamp provider
│   ├── tsa.py                  # RFC 3161 timestamp authority client
│   ├── reporting/              # HTML report generator (generator.py, template.py)
│   └── vfs/                    # Virtual File System (base / directory / archive / tsk)
│
├── plugins/                    # 13 artifact parsers
│   ├── accounts_parser.py      # Device accounts
│   ├── calllog_parser.py       # Call history
│   ├── chrome_history_parser.py# Browser history & downloads
│   ├── contacts_parser.py      # Contacts database
│   ├── email_parser.py         # Email extraction
│   ├── instagram_parser.py     # Instagram data
│   ├── installed_apps_parser.py# Installed packages
│   ├── location_parser.py      # GPS & location data
│   ├── media_scanner.py        # Media files (EXIF, metadata)
│   ├── sms_parser.py           # SMS/MMS extraction
│   ├── telegram_parser.py      # Telegram messages
│   ├── whatsapp_detector.py    # WhatsApp DB presence marker
│   └── whatsapp_parser.py      # WhatsApp messages
│
├── orchestrator/               # Legacy orchestration modules
├── tests/                      # Test suite (15 test_*.py files)
└── docs/                       # Documentation
```

---

## Getting Started

### Prerequisites

- **Python 3.10+**
- **Linux** (tested on Kali, Ubuntu, Debian; core suite also passes on Windows)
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

Pass `--passphrase <value>` for non-interactive runs, or omit it to be prompted securely via `getpass`. Record the SHA-256 public key fingerprint printed by `init` outside the bundle.

```bash
# Initialize a new case (prints Investigator Public Key Fingerprint)
python3 main.py init \
  --case-id "CASE_001" \
  --output ./cases/my_case \
  --investigator-name "Officer Name" \
  --passphrase "change-me"

# Link evidence source (stores absolute path only; read-only)
python3 main.py ingest --case-dir ./cases/my_case --source /path/to/evidence --passphrase "change-me"

# Baseline all evidence files
python3 main.py scan --case-dir ./cases/my_case --passphrase "change-me"

# Run all 13 plugins
python3 main.py run-plugins --case-dir ./cases/my_case --passphrase "change-me"

# Build timeline (timeline.json / timeline.csv) & run in-memory correlation
python3 main.py process --case-dir ./cases/my_case --passphrase "change-me"

# Generate report.html directly from case.db
python3 main.py report --case-dir ./cases/my_case --passphrase "change-me"

# Seal & export bundle (checks drift, requests TSA over seal.json, signs, zips)
python3 main.py export --case-dir ./cases/my_case --passphrase "change-me"
```

---

## Security Model

| Component | Algorithm | Purpose |
|---|---|---|
| **Digital Signatures** | Ed25519 | Binds investigator key to `seal.json` (Base64) and detached `.sig` files (hex) |
| **File Integrity** | SHA-256 | Hashes every evidence file in `baseline_files` and every top-level file in `manifest.json` |
| **Merkle Trees** | SHA-256 binary tree | Aggregates artifact, custody log, and baseline hashes into verifiable roots |
| **Key Encryption** | `BestAvailableEncryption` (PKCS8 PEM) | Protects `keys/investigator.pem` at rest with passphrase |
| **Signer Pinning** | SHA-256 of DER SPKI public key | Authenticates signer via out-of-band `--expect-fingerprint` |
| **Timestamping** | RFC 3161 TSA (optional) | Requests external timestamp over finished `seal.json` bytes; verifier checks presence only |

### Independent Verification

```bash
# Recommended: pin the fingerprint recorded at case init
python3 xtractr_verify.py verify ./unzipped_bundle \
  --pub-key ./unzipped_bundle/investigator.pub \
  --expect-fingerprint <sha256-fingerprint>

# Pass --working-case only when verifying an unexported working case directory
# (allows top-level keys/ and exports/). Do NOT pass it for unzipped bundles.
python3 xtractr_verify.py verify ./cases/my_case \
  --pub-key ./cases/my_case/investigator.pub \
  --expect-fingerprint <sha256-fingerprint> \
  --working-case

# Integrity-only check when no out-of-band fingerprint is available
# Prints: INTERNALLY CONSISTENT; SIGNER UNAUTHENTICATED
python3 xtractr_verify.py verify ./unzipped_bundle \
  --pub-key ./unzipped_bundle/investigator.pub \
  --allow-unpinned

# Implementation parity self-test (xtractr_verify.py vs core/integrity.py)
python3 xtractr_verify.py self-test
```

---

## Docker

```bash
# Build image
docker build -t xtractr:latest .

# Run CLI interactively (ENTRYPOINT is python main.py; -it allows passphrase prompt)
# For non-interactive runs, omit -it and pass --passphrase <value>
docker run --rm -it --env-file .env.forensic \
  -v /path/to/evidence:/evidence:ro \
  -v /path/to/output:/output \
  xtractr:latest init --case-id CASE_001 --output /output/case --investigator-name "Officer"

# Run test suite inside container
docker run --rm --entrypoint make xtractr:latest test

# Verify an unzipped, exported bundle (strict by default; rejects keys/ and exports/)
docker run --rm \
  -v /path/to/unzipped_bundle:/bundle:ro \
  --entrypoint python xtractr:latest \
  xtractr_verify.py verify /bundle --expect-fingerprint <sha256-fingerprint>
```

---

## Testing

```bash
PYTHONHASHSEED=0 LC_ALL=C TZ=UTC python3 -m pytest tests/ -v
```

Or via `Makefile`:

```bash
make test             # Core tests (excludes benchmark & determinism)
make test-benchmark   # Parser accuracy against golden dataset
make test-determinism # Dual-run determinism check
make test-all         # All 15 test files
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

## System, Evidence & Integrity Graphs

All 12 graphs below match the actual CLI codebase after the security, test, and Docker fixes.

**Color Legend (Consistent Across All 12 Graphs):** Sky Blue = Atomic Primitives · Slate = Runtime/Env · Purple = Identity & Keys · Royal Blue = Evidence & VFS · Cyan = Baseline · Teal = Plugins · Indigo = `case.db` & Ledger · Amber = Processing/Reports/Warnings · Crimson = Export/Seal/Failures · Emerald Green = Verifier/Pass · Magenta = Tests

### Table of Contents

1. [Evidence Source & Export Bundle Linking Graph](#1-evidence-source--export-bundle-linking-graph)
2. [Complete File & Signature Integrity Graph](#2-complete-file--signature-integrity-graph)
3. [Step-by-Step Verification Flowchart](#3-step-by-step-verification-flowchart)
4. [Key Lifecycle & Cryptographic Identity Graph](#4-key-lifecycle--cryptographic-identity-graph)
5. [Chain-of-Custody Event Graph](#5-chain-of-custody-event-graph-dual-sqlite--jsonl-ledger)
6. [Tamper Detection & Verified Test Coverage Graph](#6-tamper-detection--verified-test-coverage-graph)
7. [Plugin Execution & Derived Artifact Lineage Graph](#7-plugin-execution--derived-artifact-lineage-graph)
8. [Timeline, Correlation & Report Data Flow Graph](#8-timeline-correlation--report-data-flow-graph)
9. [End-to-End Case Lifecycle State Machine](#9-end-to-end-case-lifecycle-state-machine)
10. [RFC 3161 Timestamping (TSA) Flow](#10-rfc-3161-timestamping-tsa-flow)
11. [Test Suite & Verification Parity Graph](#11-test-suite--verification-parity-graph)
12. [End-to-End Architecture Graph (Init→ System → Verification)](#12-end-to-end-architecture-graph-init-system--verification)

---

### 1. Evidence Source & Export Bundle Linking Graph

**Sources:** `main.py`, `core/ingest.py`, `core/baseline.py`, `core/database.py`, `core/export.py`, `xtractr_verify.py`

> Raw evidence files are **never copied** into the case directory or packed into the exported ZIP bundle. Only file paths and SHA-256 hashes are stored in `case.db: baseline_files` and rolled into `seal.evidence_root`.

```mermaid
flowchart TD
    subgraph SRC["1. Original Evidence Source (Read-Only, External)"]
        EVID["Evidence Folder / Archive / Image<br/>(Dir | .zip/.tar | .dd/.raw/.img/.e01)"]
    end

    subgraph INGEST["2. Ingest & Virtual Filesystem (No Copy Made)"]
        MAIN_ING["main.py ingest"]
        META["case.db: case_metadata<br/>key='source_path' = abspath(source)"]
        CUST_ACQ["case.db: custody_events<br/>EVIDENCE_ACQUIRED"]
        VFS["core/ingest.py: get_vfs(source_path)<br/>DirectoryVFS | ArchiveVFS | TskVFS"]
    end

    EVID -->|"os.path.exists()"| MAIN_ING
    MAIN_ING -->|"stores path only"| META
    MAIN_ING -->|"logs event"| CUST_ACQ
    META -->|"resolved at scan / run-plugins / export"| VFS
    EVID -.->|"read-only streaming"| VFS

    subgraph DB["3. Case Database (case.db)"]
        BASE["baseline_files<br/>(path, size, mtime, sha256)"]
        ARTS["derived_artifacts<br/>(execution_id, artifact_type, source_path,<br/>sha256, plugin_name, plugin_version, details, actor)"]
        CUST["custody_events + case_custody_ledger.jsonl<br/>(prev_event_hash -> this_event_hash)"]
        PLUG["plugin_runs<br/>(plugin_name, plugin_source_hash)"]
    end

    VFS -->|"core/baseline.py: create_baseline()"| BASE
    VFS -->|"core/plugin_engine.py: run_all(vfs)"| ARTS
    BASE -->|"BASELINE_COMPLETE"| CUST

    subgraph EXPORT["4. Export Pipeline (core/export.py: ExportManager.create_bundle)"]
        RM_TSR["Remove any stale seal_tsa.tsr"]
        TOCTOU["Fail-Closed TOCTOU Check<br/>1. Abort if any BASELINE_ERROR<br/>2. Abort if source_path missing / VFS fails<br/>3. core.baseline.check_drift(vfs, db)"]
        TSA_REQ["Log TSA_REQUESTED before DB snapshot"]
        SEAL["seal.json + seal.json.sig<br/>evidence_root = Merkle(baseline_files.sha256)<br/>artifact_root, log_root, system_root"]
        TSA_SEND["TSAClient().request_timestamp(seal_bytes)<br/>(optional seal_tsa.tsr; no post-snapshot DB writes)"]
        MAN["manifest.json + manifest.json.sig<br/>SHA-256 of packed bundle files"]
    end

    RM_TSR --> TOCTOU
    VFS --> TOCTOU
    BASE -->|"expected path, sha256"| TOCTOU
    TOCTOU -->|"any drift / error -> TOCTOU_TAMPER_DETECTED (exit 10)"| CUST
    TOCTOU -->|"pass -> TOCTOU_VERIFIED"| TSA_REQ
    TSA_REQ --> SEAL
    BASE -->|"evidence_root + baseline_file_count"| SEAL
    ARTS -->|"artifact_root + artifact_count"| SEAL
    CUST -->|"log_root + log_entry_count"| SEAL
    PLUG -->|"parser_version_manifest + build_hash"| SEAL
    SEAL -->|"exact seal.json bytes"| TSA_SEND
    SEAL --> MAN
    TSA_SEND -.->|"if token received"| MAN

    subgraph ZIP["5. Exported Bundle (<case_id>_xtractr_bundle_<ts>.zip)"]
        Z_FILES["case.db + case.db.sig<br/>seal.json + seal.json.sig<br/>report.html + report.html.sig<br/>timeline.json + timeline.csv<br/>case_custody_ledger.jsonl + .sig<br/>investigator.pub (+ investigator.crt if exists)<br/>seal_tsa.tsr (if TSA responded)<br/>manifest.json + manifest.json.sig"]
    end

    MAN --> Z_FILES
    Z_FILES -->|"verified on disk (no raw evidence inside)"| VER["xtractr_verify.py verify &lt;dir&gt;"]
    classDef cAtom   fill:#0c4a6e,stroke:#38bdf8,color:#f0f9ff
    classDef cEnv    fill:#334155,stroke:#94a3b8,color:#f8fafc
    classDef cCrypto fill:#4c1d95,stroke:#c084fc,color:#faf5ff
    classDef cSrc    fill:#1e3a8a,stroke:#60a5fa,color:#eff6ff
    classDef cBase   fill:#155e75,stroke:#22d3ee,color:#ecfeff
    classDef cPlug   fill:#115e59,stroke:#2dd4bf,color:#f0fdfa
    classDef cDb     fill:#312e81,stroke:#818cf8,color:#eef2ff
    classDef cProc   fill:#78350f,stroke:#fbbf24,color:#fffbeb
    classDef cExp    fill:#7f1d1d,stroke:#f87171,color:#fef2f2
    classDef cVer    fill:#14532d,stroke:#4ade80,color:#f0fdf4
    classDef cPass   fill:#166534,stroke:#22c55e,stroke-width:3px,color:#ffffff
    classDef cWarn   fill:#78350f,stroke:#f59e0b,color:#fef3c7
    classDef cTest   fill:#831843,stroke:#f472b6,color:#fdf2f8
    style SRC    fill:#172554,stroke:#3b82f6,stroke-width:2px,color:#dbeafe
    style INGEST fill:#172554,stroke:#60a5fa,stroke-width:2px,color:#dbeafe
    style DB     fill:#1e1b4b,stroke:#6366f1,stroke-width:2px,color:#e0e7ff
    style EXPORT fill:#450a0a,stroke:#ef4444,stroke-width:2px,color:#fee2e2
    style ZIP    fill:#450a0a,stroke:#f87171,stroke-width:2px,color:#fee2e2
    class EVID,VFS cSrc
    class MAIN_ING cEnv
    class META,CUST_ACQ,ARTS,CUST,PLUG cDb
    class BASE cBase
    class RM_TSR,TOCTOU,TSA_REQ,SEAL,TSA_SEND,MAN,Z_FILES cExp
    class VER cVer
```

#### How Each Link Works

| Link | Where It Lives | How It Connects |
|---|---|---|
| **Source → Case** | `main.py` ([L120-L121](main.py#L120-L121)) | Stores only `os.path.abspath(args.source)` in `case_metadata.source_path` and logs `EVIDENCE_ACQUIRED`. |
| **Case → VFS** | `core/ingest.py` ([L12-L37](core/ingest.py#L12-L37)) | `get_vfs()` dispatches `source_path` to `DirectoryVFS`, `ArchiveVFS`, or `TskVFS`. |
| **VFS → Baseline** | `core/baseline.py` ([L10-L52](core/baseline.py#L10-L52)), `core/database.py` ([L37](core/database.py#L37)) | Walks VFS, hashes each file with SHA-256, and stores `(path, size, mtime, sha256)` in `baseline_files`. |
| **Pre-Export TOCTOU** | `core/export.py` ([L248-L295](core/export.py#L248-L295)), `core/baseline.py` ([L54-L100](core/baseline.py#L54-L100)) | Fails closed (exit `10`) on any `BASELINE_ERROR`, missing `source_path`, VFS open failure, or any `modified`/`missing`/`new` file returned by `check_drift()`. |
| **Baseline → Seal** | `core/export.py` ([L66](core/export.py#L66)) | Computes `evidence_root = compute_merkle_root(evidence_hashes)` from `SELECT sha256 FROM baseline_files ORDER BY path ASC` and embeds it in `seal.json`. |
| **Bundle Packing** | `core/export.py` ([L192-L245](core/export.py#L192-L245)) | Packs only case metadata, database, report, timeline, JSONL ledger, keys/cert, optional `seal_tsa.tsr`, signatures, and `manifest.json`. Raw evidence files are **not** included. |

---

### 2. Complete File & Signature Integrity Graph

**Sources:** `core/export.py` (`create_bundle`), `xtractr_verify.py` (`verify_merkle_seal`, `main`)

```mermaid
flowchart TD
    subgraph TRUST["Trust Anchor (Signing Key & Identity)"]
        OOB["Out-of-Band Fingerprint Pin<br/>(--expect-fingerprint)"]
        PUB["investigator.pub<br/>(Ed25519 Public Key, SPKI PEM)"]
        CRT["investigator.crt<br/>(Optional Self-Signed X.509 Cert)"]
    end

    OOB -->|"SHA-256(DER SPKI) must match"| PUB
    CRT -.->|"optional pubkey extraction"| PUB

    subgraph L1["Layer 1: Bundle Manifest (Outer Envelope)"]
        MAN["manifest.json<br/>(case_id, created_at, files SHA-256 map)"]
        MAN_SIG["manifest.json.sig<br/>(hex Ed25519 sig over raw manifest.json)"]
    end

    PUB -->|"verifies"| MAN_SIG
    MAN_SIG -->|"authenticates"| MAN

    subgraph L2["Layer 2: Detached Artifact Signatures (.sig = hex Ed25519)"]
        DB["case.db"]
        DB_SIG["case.db.sig"]
        SEAL["seal.json<br/>(also has embedded base64 'signature')"]
        SEAL_SIG["seal.json.sig"]
        REP["report.html"]
        REP_SIG["report.html.sig"]
        JSONL["case_custody_ledger.jsonl"]
        JSONL_SIG["case_custody_ledger.jsonl.sig"]
    end

    MAN -->|"SHA-256"| DB & DB_SIG & SEAL & SEAL_SIG & REP & REP_SIG & JSONL & JSONL_SIG
    PUB -->|"verifies required .sig"| DB_SIG & SEAL_SIG & REP_SIG
    DB_SIG -->|"authenticates"| DB
    SEAL_SIG -->|"authenticates"| SEAL
    REP_SIG -->|"authenticates"| REP
    JSONL_SIG -.->|"created &amp; hashed in manifest<br/>(not in SIGNED_ARTIFACTS loop)"| JSONL

    subgraph L3["Layer 3: Cryptographic Seal & Database Integrity"]
        S_ART["seal.artifact_root + artifact_count"]
        S_LOG["seal.log_root + log_entry_count"]
        S_SYS["seal.system_root<br/>= SHA256(artifact_root || log_root)"]
        S_EV["seal.evidence_root + baseline_file_count"]
        S_BLD["seal.build_hash<br/>= SHA256(parser_version_manifest)"]
        S_FP["seal.investigator_fingerprint"]

        T_ART["case.db: derived_artifacts"]
        T_LOG["case.db: custody_events"]
        T_BASE["case.db: baseline_files"]
        T_PLUG["case.db: plugin_runs"]
    end

    PUB -->|"verifies embedded b64 'signature'"| SEAL
    SEAL --> S_ART & S_LOG & S_SYS & S_EV & S_BLD & S_FP
    PUB -->|"matches"| S_FP
    T_ART -->|"recomputed Merkle root"| S_ART
    T_LOG -->|"recomputed Merkle root"| S_LOG
    T_LOG <-->|"field-by-field cross-check"| JSONL
    S_ART & S_LOG --> S_SYS
    T_BASE -->|"recomputed Merkle root"| S_EV
    T_PLUG -.->|"recorded in seal"| S_BLD

    subgraph L4["Layer 4: Supporting Exported Files"]
        TL_J["timeline.json"]
        TL_C["timeline.csv"]
        TSA["seal_tsa.tsr<br/>(if TSA responded)"]
    end

    MAN -->|"SHA-256"| TL_J & TL_C & TSA
    SEAL -.->|"requested over finished seal.json bytes"| TSA
    classDef cAtom   fill:#0c4a6e,stroke:#38bdf8,color:#f0f9ff
    classDef cEnv    fill:#334155,stroke:#94a3b8,color:#f8fafc
    classDef cCrypto fill:#4c1d95,stroke:#c084fc,color:#faf5ff
    classDef cSrc    fill:#1e3a8a,stroke:#60a5fa,color:#eff6ff
    classDef cBase   fill:#155e75,stroke:#22d3ee,color:#ecfeff
    classDef cPlug   fill:#115e59,stroke:#2dd4bf,color:#f0fdfa
    classDef cDb     fill:#312e81,stroke:#818cf8,color:#eef2ff
    classDef cProc   fill:#78350f,stroke:#fbbf24,color:#fffbeb
    classDef cExp    fill:#7f1d1d,stroke:#f87171,color:#fef2f2
    classDef cVer    fill:#14532d,stroke:#4ade80,color:#f0fdf4
    classDef cPass   fill:#166534,stroke:#22c55e,stroke-width:3px,color:#ffffff
    classDef cWarn   fill:#78350f,stroke:#f59e0b,color:#fef3c7
    classDef cTest   fill:#831843,stroke:#f472b6,color:#fdf2f8
    style TRUST fill:#2e1065,stroke:#a855f7,stroke-width:2px,color:#f3e8ff
    style L1    fill:#450a0a,stroke:#ef4444,stroke-width:2px,color:#fee2e2
    style L2    fill:#450a0a,stroke:#f87171,stroke-width:2px,color:#fee2e2
    style L3    fill:#1e1b4b,stroke:#6366f1,stroke-width:2px,color:#e0e7ff
    style L4    fill:#422006,stroke:#f59e0b,stroke-width:2px,color:#fef3c7
    class OOB,PUB,CRT cCrypto
    class MAN,MAN_SIG,DB_SIG,SEAL,SEAL_SIG,REP_SIG,JSONL_SIG,TSA cExp
    class DB,JSONL,T_ART,T_LOG,T_BASE,T_PLUG,S_ART,S_LOG,S_SYS,S_EV,S_BLD,S_FP cDb
    class REP,TL_J,TL_C cProc
```

#### Actual Bundle Inventory (`core/export.py` [L192-L245](core/export.py#L192-L245))

| File | Link / Protection | Verified By |
|---|---|---|
| `investigator.pub` | Out-of-band SHA-256 DER fingerprint pin (`--expect-fingerprint`) | `xtractr_verify.py` (matches `seal.investigator_fingerprint`) |
| `investigator.crt` | Optional self-signed X.509 cert | Auto-detected if `.pub` missing; hashed in `manifest.json` |
| `manifest.json` | Required; signed by `manifest.json.sig` | `xtractr_verify.py` (exit `10` if missing) |
| `manifest.json.sig` | Required; hex Ed25519 signature over `manifest.json` | `xtractr_verify.py` (exit `11` if missing/invalid) |
| `case.db` | Required; `case.db.sig` + `manifest.json` + `PRAGMA integrity_check` + Merkle roots | `xtractr_verify.py` |
| `case.db.sig` | Required; hex Ed25519 signature | `xtractr_verify.py` (`REQUIRED_SIGS` + `SIGNED_ARTIFACTS`) |
| `seal.json` | Required; embedded Base64 Ed25519 `"signature"` + `seal.json.sig` + `manifest.json` | `xtractr_verify.py` (`verify_merkle_seal`) |
| `seal.json.sig` | Required; hex Ed25519 signature | `xtractr_verify.py` (`REQUIRED_SIGS` + `SIGNED_ARTIFACTS`) |
| `report.html` | Required; `report.html.sig` + `manifest.json` | `xtractr_verify.py` (exit `10` if missing) |
| `report.html.sig` | Required; hex Ed25519 signature | `xtractr_verify.py` (`REQUIRED_SIGS` + `SIGNED_ARTIFACTS`) |
| `case_custody_ledger.jsonl` | Required; `manifest.json` + field-by-field cross-check vs `custody_events` | `xtractr_verify.py` (`verify_jsonl_ledger`, exit `10` if missing, `14` on mismatch) |
| `case_custody_ledger.jsonl.sig` | Created & hashed in `manifest.json` | `manifest.json` SHA-256 check (not in `SIGNED_ARTIFACTS` loop) |
| `timeline.json`, `timeline.csv` | Hashed in `manifest.json` | `manifest.json` SHA-256 check |
| `seal_tsa.tsr` | Optional (included only if TSA returned HTTP 200); hashed in `manifest.json` | Presence & size reported only (**NOT cryptographically validated**) |

---

### 3. Step-by-Step Verification Flowchart

**Source:** `xtractr_verify.py` ([L631-L915](xtractr_verify.py#L631-L915))

```mermaid
flowchart TD
    START(["Start: xtractr_verify.py verify &lt;dir&gt;<br/>(or legacy --case-dir &lt;dir&gt;)"])

    S0["Step 0: Resolve Public Key<br/>1. --cert (extract from X.509)<br/>2. --pub-key<br/>3. Auto-detect investigator.pub / keys/investigator.pub<br/>4. Auto-detect investigator.crt / keys/investigator.crt"]
    FAIL_KEY(["FAIL — Exit 1"])

    S1["Step 1: Essential Files Check<br/>case.db &amp; seal.json must exist"]
    FAIL_MISS(["FAIL — Exit 1"])

    S2["Step 2: SQLite Physical Integrity<br/>PRAGMA integrity_check == 'ok'"]
    FAIL_DB(["FAIL — Exit 1"])

    S2B{"Step 2b: Signer Pinning<br/>--expect-fingerprint provided?"}
    S2B_MATCH{"SHA-256(DER SPKI)<br/>matches pin?"}
    S2B_ALLOW{"--allow-unpinned set?"}
    PIN_OK["signer_authenticated = True"]
    PIN_WARN["signer_authenticated = False<br/>(unauthenticated warning)"]
    FAIL_PIN(["FAIL — Exit 11"])

    S3_REQ["Step 3: Required Files &amp; Signatures<br/>Files (exit 10): manifest.json, report.html, JSONL ledger<br/>Sigs (exit 11): manifest.json.sig, case.db.sig,<br/>seal.json.sig, report.html.sig"]
    FAIL_REQ_F(["FAIL — Exit 10"])
    FAIL_REQ_S(["FAIL — Exit 11"])

    S3A["Step 3a: Verify manifest.json.sig (hex Ed25519)"]
    FAIL_MSIG(["FAIL — Exit 11"])

    S3B["Step 3b: Verify manifest.json Hashes<br/>+ Walk Directory for Unlisted Files<br/>(strict by default; --working-case skips keys/ and exports/)"]
    FAIL_MHASH(["FAIL — Exit 10"])

    S4["Step 4: Verify Required Artifact Signatures<br/>case.db.sig, seal.json.sig, report.html.sig"]
    FAIL_ASIG(["FAIL — Exit 11"])

    S5["Step 5: Verify SQLite Custody Hash Chain<br/>GENESIS -> prev_event_hash -> this_event_hash"]
    FAIL_LED(["FAIL — Exit 10"])

    S5B["Step 5b: JSONL ↔ SQLite Cross-Validation<br/>All fields compared"]
    FAIL_JSONL(["FAIL — Exit 14"])

    S6["Step 6: verify_merkle_seal()<br/>schema_version, artifact_root, log_root, system_root,<br/>evidence_root, counts, investigator_fingerprint,<br/>build_hash, embedded Base64 Ed25519 signature"]
    FAIL_SEAL(["FAIL — Exit 10 / 11 / 12 / 13"])

    S7["Step 7: TSA Token Presence Check<br/>(seal_tsa.tsr size reported;<br/>NOT cryptographically verified)"]

    FINAL{"signer_authenticated<br/>== True?"}
    OK_V(["VERIFICATION SUCCESSFUL — Exit 0"])
    OK_IC(["INTERNALLY CONSISTENT;<br/>SIGNER UNAUTHENTICATED — Exit 0"])

    START --> S0
    S0 -->|"missing"| FAIL_KEY
    S0 -->|"found"| S1
    S1 -->|"missing"| FAIL_MISS
    S1 -->|"ok"| S2
    S2 -->|"corrupt"| FAIL_DB
    S2 -->|"ok"| S2B

    S2B -->|"yes"| S2B_MATCH
    S2B_MATCH -->|"no"| FAIL_PIN
    S2B_MATCH -->|"yes"| PIN_OK
    S2B -->|"no"| S2B_ALLOW
    S2B_ALLOW -->|"no"| FAIL_PIN
    S2B_ALLOW -->|"yes"| PIN_WARN

    PIN_OK & PIN_WARN --> S3_REQ
    S3_REQ -->|"missing file"| FAIL_REQ_F
    S3_REQ -->|"missing sig"| FAIL_REQ_S
    S3_REQ -->|"ok"| S3A
    S3A -->|"invalid"| FAIL_MSIG
    S3A -->|"valid"| S3B
    S3B -->|"mismatch / unlisted"| FAIL_MHASH
    S3B -->|"ok"| S4
    S4 -->|"invalid"| FAIL_ASIG
    S4 -->|"valid"| S5
    S5 -->|"broken"| FAIL_LED
    S5 -->|"valid"| S5B
    S5B -->|"mismatch"| FAIL_JSONL
    S5B -->|"valid"| S6
    S6 -->|"failed"| FAIL_SEAL
    S6 -->|"valid"| S7
    S7 --> FINAL
    FINAL -->|"yes"| OK_V
    FINAL -->|"no"| OK_IC
    classDef cAtom   fill:#0c4a6e,stroke:#38bdf8,color:#f0f9ff
    classDef cEnv    fill:#334155,stroke:#94a3b8,color:#f8fafc
    classDef cCrypto fill:#4c1d95,stroke:#c084fc,color:#faf5ff
    classDef cSrc    fill:#1e3a8a,stroke:#60a5fa,color:#eff6ff
    classDef cBase   fill:#155e75,stroke:#22d3ee,color:#ecfeff
    classDef cPlug   fill:#115e59,stroke:#2dd4bf,color:#f0fdfa
    classDef cDb     fill:#312e81,stroke:#818cf8,color:#eef2ff
    classDef cProc   fill:#78350f,stroke:#fbbf24,color:#fffbeb
    classDef cExp    fill:#7f1d1d,stroke:#f87171,color:#fef2f2
    classDef cVer    fill:#14532d,stroke:#4ade80,color:#f0fdf4
    classDef cPass   fill:#166534,stroke:#22c55e,stroke-width:3px,color:#ffffff
    classDef cWarn   fill:#78350f,stroke:#f59e0b,color:#fef3c7
    classDef cTest   fill:#831843,stroke:#f472b6,color:#fdf2f8
    class START,S0,S1,S2,S3_REQ,S3A,S3B,S4,S5,S5B,S6 cVer
    class S2B,S2B_MATCH,S2B_ALLOW,PIN_OK,FINAL cCrypto
    class PIN_WARN,S7,OK_IC cWarn
    class OK_V cPass
    class FAIL_KEY,FAIL_MISS,FAIL_DB,FAIL_PIN,FAIL_REQ_F,FAIL_REQ_S,FAIL_MSIG,FAIL_MHASH,FAIL_ASIG,FAIL_LED,FAIL_JSONL,FAIL_SEAL cExp
```

#### Exit Codes (`xtractr_verify.py`)

| Code | Constant | Meaning |
|---:|---|---|
| `0` | `EXIT_OK` | Passed (`VERIFICATION SUCCESSFUL` if pinned, `INTERNALLY CONSISTENT; SIGNER UNAUTHENTICATED` if `--allow-unpinned`). |
| `1` | `EXIT_GENERAL` | Missing public key/cert, missing `case.db`/`seal.json`, or SQLite corruption. |
| `10` | `EXIT_MERKLE_MISMATCH` | Missing `manifest.json`/`report.html`/JSONL, manifest hash mismatch, unlisted file, broken ledger chain, or Merkle root/count mismatch. |
| `11` | `EXIT_SIGNATURE_INVALID` | Missing or mismatched signer pin (without `--allow-unpinned`), missing/invalid required `.sig`, or invalid `seal.json` signature. |
| `12` | `EXIT_SCHEMA_MISMATCH` | Missing `schema_version` in `seal.json`. |
| `13` | `EXIT_VERSION_DRIFT` | `build_hash` mismatch vs `parser_version_manifest`. |
| `14` | `EXIT_JSONL_MISMATCH` | `case_custody_ledger.jsonl` differs from `case.db: custody_events`. |

---

### 4. Key Lifecycle & Cryptographic Identity Graph

**Sources:** `core/crypto.py` ([L1-L205](core/crypto.py#L1-L205)), `main.py` ([L70-L99](main.py#L70-L99)), `xtractr_verify.py` ([L738-L759](xtractr_verify.py#L738-L759))

```mermaid
flowchart TD
    PASS["Passphrase<br/>(--passphrase CLI flag or getpass prompt)"]
    GEN["IdentityManager._generate_keys()<br/>ed25519.Ed25519PrivateKey.generate()"]
    PRIV["keys/investigator.pem<br/>PKCS8 PEM + BestAvailableEncryption<br/>chmod 0600"]
    PUB["keys/investigator.pub<br/>SubjectPublicKeyInfo PEM"]
    CERT["keys/investigator.crt<br/>Self-signed X.509 (5-yr validity)"]
    FP_PRINT["main.py init prints:<br/>Investigator Public Key Fingerprint (SHA-256)"]
    LEGACY["Legacy unencrypted key fallback<br/>(re-encrypted on load)"]

    subgraph SIGN["Signing Operations (ExportManager)"]
        S_SEAL["seal.json embedded 'signature'<br/>(Base64 Ed25519 over canonical_json)"]
        S_DET["Detached .sig files (Hex Ed25519):<br/>seal.json.sig, case.db.sig, report.html.sig,<br/>manifest.json.sig, case_custody_ledger.jsonl.sig"]
    end

    subgraph BUNDLE["Shipped in Export ZIP"]
        B_PUB["investigator.pub"]
        B_CRT["investigator.crt (if exists)"]
    end

    subgraph VERIFY["Verification Signer Pinning"]
        OOB["Out-of-Band Pin (--expect-fingerprint)"]
        PIN_CHECK{"SHA-256(DER SPKI) matches?"}
        V_TRUST["VERIFICATION SUCCESSFUL (Exit 0)"]
        V_WARN["INTERNALLY CONSISTENT;<br/>SIGNER UNAUTHENTICATED (Exit 0)"]
        V_FAIL["FAIL (Exit 11)"]
    end

    PASS --> GEN
    GEN --> PRIV & PUB & CERT
    PUB --> FP_PRINT
    PRIV -->|"load_or_generate_keys()"| LEGACY
    LEGACY -->|"re-saves encrypted"| PRIV

    PRIV -->|"sign_data()"| S_SEAL & S_DET
    PUB -->|"copied on export"| B_PUB
    CERT -->|"copied on export"| B_CRT

    B_PUB --> PIN_CHECK
    B_CRT -.->|"optional pubkey extraction"| PIN_CHECK
    OOB --> PIN_CHECK
    PIN_CHECK -->|"match"| V_TRUST
    PIN_CHECK -->|"no pin + --allow-unpinned"| V_WARN
    PIN_CHECK -->|"mismatch or neither flag"| V_FAIL
    classDef cAtom   fill:#0c4a6e,stroke:#38bdf8,color:#f0f9ff
    classDef cEnv    fill:#334155,stroke:#94a3b8,color:#f8fafc
    classDef cCrypto fill:#4c1d95,stroke:#c084fc,color:#faf5ff
    classDef cSrc    fill:#1e3a8a,stroke:#60a5fa,color:#eff6ff
    classDef cBase   fill:#155e75,stroke:#22d3ee,color:#ecfeff
    classDef cPlug   fill:#115e59,stroke:#2dd4bf,color:#f0fdfa
    classDef cDb     fill:#312e81,stroke:#818cf8,color:#eef2ff
    classDef cProc   fill:#78350f,stroke:#fbbf24,color:#fffbeb
    classDef cExp    fill:#7f1d1d,stroke:#f87171,color:#fef2f2
    classDef cVer    fill:#14532d,stroke:#4ade80,color:#f0fdf4
    classDef cPass   fill:#166534,stroke:#22c55e,stroke-width:3px,color:#ffffff
    classDef cWarn   fill:#78350f,stroke:#f59e0b,color:#fef3c7
    classDef cTest   fill:#831843,stroke:#f472b6,color:#fdf2f8
    style SIGN   fill:#450a0a,stroke:#ef4444,stroke-width:2px,color:#fee2e2
    style BUNDLE fill:#450a0a,stroke:#f87171,stroke-width:2px,color:#fee2e2
    style VERIFY fill:#052e16,stroke:#22c55e,stroke-width:2px,color:#dcfce7
    class PASS,GEN,PRIV,PUB,CERT,FP_PRINT,B_PUB,B_CRT,OOB,PIN_CHECK cCrypto
    class LEGACY,V_WARN cWarn
    class S_SEAL,S_DET,V_FAIL cExp
    class V_TRUST cPass
```

---

### 5. Chain-of-Custody Event Graph (Dual SQLite + JSONL Ledger)

**Sources:** `core/database.py` ([L106-L165](core/database.py#L106-L165)), `core/environment.py` ([L1-L74](core/environment.py#L1-L74)), `core/export.py` ([L44-L60](core/export.py#L44-L60)), `main.py`

> Successful plugin runs are recorded in the **`plugin_runs`** table, **not** in `custody_events`. Only plugin failures/tampering (`PLUGIN_LOAD_FAIL`, `PLUGIN_SOURCE_TAMPERED`, `PLUGIN_RESOURCE_LIMIT`, `PLUGIN_TIMEOUT`, `PLUGIN_ERROR`, `ENGINE_ERROR`) write to `custody_events`.

```mermaid
flowchart LR
    G["GENESIS_HASH_0000...0000"]

    E1["CASE_INIT<br/>(actor: USER)"]
    E2["ENVIRONMENT_HASH<br/>Merkle root of core/*.py &amp; plugins/*.py"]
    E3["EVIDENCE_ACQUIRED<br/>source_path recorded"]
    E4["BASELINE_COMPLETE<br/>(or BASELINE_ERROR per failed file)"]
    E5["PROCESSING_COMPLETE<br/>Timeline &amp; Correlation finished"]
    E6["REPORT_GENERATED<br/>HTML report created"]
    E7["TOCTOU_VERIFIED<br/>(or TOCTOU_TAMPER_DETECTED -> Exit 10)"]
    E8["TSA_REQUESTED<br/>Last custody event before DB snapshot"]
    STOP["DB Snapshot &amp; Seal<br/>NO events written after this point"]

    G -->|"prev_event_hash"| E1
    E1 --> E2 --> E3 --> E4 --> E5 --> E6 --> E7 --> E8
    E8 -.->|"Merkle-rooted into seal.log_root"| STOP

    subgraph PLUGIN_LOG["Plugin Error Events (Only on Failure)"]
        PE["PLUGIN_LOAD_FAIL / PLUGIN_SOURCE_TAMPERED /<br/>PLUGIN_RESOURCE_LIMIT / PLUGIN_TIMEOUT /<br/>PLUGIN_ERROR / ENGINE_ERROR"]
    end
    PE -.->|"inserted between E4 and E5 if triggered"| E5

    subgraph STORAGE["Dual Storage (Every log_event() writes both)"]
        SQL["case.db: custody_events<br/>SHA256(ts|action|details|source_hash|prev_hash|actor)"]
        JSONL["case_custody_ledger.jsonl<br/>Append-only twin (flush + fsync)"]
    end

    E1 & E2 & E3 & E4 & E5 & E6 & E7 & E8 --> SQL
    E1 & E2 & E3 & E4 & E5 & E6 & E7 & E8 --> JSONL
    SQL <-->|"field-by-field cross-check (Exit 14)"| JSONL
    classDef cAtom   fill:#0c4a6e,stroke:#38bdf8,color:#f0f9ff
    classDef cEnv    fill:#334155,stroke:#94a3b8,color:#f8fafc
    classDef cCrypto fill:#4c1d95,stroke:#c084fc,color:#faf5ff
    classDef cSrc    fill:#1e3a8a,stroke:#60a5fa,color:#eff6ff
    classDef cBase   fill:#155e75,stroke:#22d3ee,color:#ecfeff
    classDef cPlug   fill:#115e59,stroke:#2dd4bf,color:#f0fdfa
    classDef cDb     fill:#312e81,stroke:#818cf8,color:#eef2ff
    classDef cProc   fill:#78350f,stroke:#fbbf24,color:#fffbeb
    classDef cExp    fill:#7f1d1d,stroke:#f87171,color:#fef2f2
    classDef cVer    fill:#14532d,stroke:#4ade80,color:#f0fdf4
    classDef cPass   fill:#166534,stroke:#22c55e,stroke-width:3px,color:#ffffff
    classDef cWarn   fill:#78350f,stroke:#f59e0b,color:#fef3c7
    classDef cTest   fill:#831843,stroke:#f472b6,color:#fdf2f8
    style PLUGIN_LOG fill:#042f2e,stroke:#14b8a6,stroke-width:2px,color:#ccfbf1
    style STORAGE    fill:#1e1b4b,stroke:#6366f1,stroke-width:2px,color:#e0e7ff
    class G cAtom
    class E1,E2 cEnv
    class E3 cSrc
    class E4 cBase
    class PE cPlug
    class E5,E6 cProc
    class E7,E8,STOP cExp
    class SQL,JSONL cDb
```

---

### 6. Tamper Detection & Verified Test Coverage Graph

**Sources:** `tests/test_security_phase1.py`, `tests/test_toctou.py`, `tests/test_mutation.py`, `tests/test_phase15.py`, `tests/test_database.py`, `tests/test_jsonl_ledger.py`, `tests/test_ledger.py`, `tests/test_crypto.py`, `tests/test_key_encryption.py`, `tests/test_signing.py`

> Every attack node below is backed by a **passing test** in the suite. Note that plugin `.py` source re-hashing runs in the **parent process** (`core/plugin_engine.py` [L260-L280](core/plugin_engine.py#L260-L280)), not the child worker; it is omitted below because no current pytest directly asserts `PLUGIN_SOURCE_TAMPERED`.

```mermaid
flowchart TD
    A1["Modify text / binary evidence file after scan"] --> G1["Export check_drift() -> Exit 10<br/>(test_toctou.py, test_security_phase1.py, test_phase15.py)"]
    A2["Add new evidence file after scan"] --> G2["Export check_drift() -> Exit 10<br/>(test_security_phase1.py)"]
    A3["Delete evidence file after scan"] --> G3["Export check_drift() -> Exit 10<br/>(test_security_phase1.py)"]
    A4["Remove source_path / unopenable VFS / BASELINE_ERROR"] --> G4["Export fail-closed abort -> Exit 10<br/>(test_security_phase1.py)"]
    A5["Edit report.html &amp; delete manifest/sigs"] --> G5["Required file/sig check -> Exit 10 / 11<br/>(test_security_phase1.py)"]
    A6["Delete manifest.json, report.html, or JSONL ledger"] --> G6["Required file check -> Exit 10<br/>(test_security_phase1.py)"]
    A7["Delete manifest.json.sig, case.db.sig, seal.json.sig, or report.html.sig"] --> G7["Required sig check -> Exit 11<br/>(test_security_phase1.py)"]
    A8["Plant unlisted file (root, subdir, exports/, or keys/)"] --> G8["Directory walk vs manifest -> Exit 10<br/>(strict by default; test_security_phase1.py)"]
    A9["Wrong fingerprint or neither pin flag supplied"] --> G9["Signer pin check -> Exit 11<br/>(test_security_phase1.py)"]
    A10["Mutate or reorder derived_artifacts in case.db"] --> G10["artifact_root mismatch -> Exit 10<br/>(test_mutation.py)"]
    A11["Modify custody_events row in case.db"] --> G11["Hash chain + log_root + JSONL check<br/>(test_mutation.py, test_phase15.py, test_database.py, test_jsonl_ledger.py, test_ledger.py)"]
    A12["Modify seal.json field or replay altered system_root"] --> G12["Signature / Merkle mismatch -> Exit 10 / 11<br/>(test_mutation.py)"]
    A13["Verify tampered bytes against Ed25519 signature"] --> G13["InvalidSignature -> False<br/>(test_crypto.py, test_key_encryption.py, test_signing.py)"]
    classDef cAtom   fill:#0c4a6e,stroke:#38bdf8,color:#f0f9ff
    classDef cEnv    fill:#334155,stroke:#94a3b8,color:#f8fafc
    classDef cCrypto fill:#4c1d95,stroke:#c084fc,color:#faf5ff
    classDef cSrc    fill:#1e3a8a,stroke:#60a5fa,color:#eff6ff
    classDef cBase   fill:#155e75,stroke:#22d3ee,color:#ecfeff
    classDef cPlug   fill:#115e59,stroke:#2dd4bf,color:#f0fdfa
    classDef cDb     fill:#312e81,stroke:#818cf8,color:#eef2ff
    classDef cProc   fill:#78350f,stroke:#fbbf24,color:#fffbeb
    classDef cExp    fill:#7f1d1d,stroke:#f87171,color:#fef2f2
    classDef cVer    fill:#14532d,stroke:#4ade80,color:#f0fdf4
    classDef cPass   fill:#166534,stroke:#22c55e,stroke-width:3px,color:#ffffff
    classDef cWarn   fill:#78350f,stroke:#f59e0b,color:#fef3c7
    classDef cTest   fill:#831843,stroke:#f472b6,color:#fdf2f8
    class A1,A2,A3,A4,A5,A6,A7,A8,A9,A10,A11,A12,A13 cExp
    class G1,G2,G3,G4,G5,G6,G7,G8,G9,G10,G11,G12,G13 cTest
```

---

### 7. Plugin Execution & Derived Artifact Lineage Graph

**Sources:** `core/plugin_engine.py` ([L1-L411](core/plugin_engine.py#L1-L411)), `core/artifact_validator.py`, `plugins/*.py`

> In `core/plugin_engine.py`, `derived_artifacts` inserts `(execution_id, artifact_type, source_path, sha256, plugin_name, plugin_version, timestamp_utc, details, actor)` at [L372-L386](core/plugin_engine.py#L372-L386) — `output_path` is **never populated** (remains `NULL`).

```mermaid
flowchart TD
    VFS["VFS (from source_path)<br/>Reconstructed per child process"]
    DISC["Sorted Plugin Discovery<br/>+ SHA-256 source hash saved in _plugin_hashes"]
    REHASH["Parent Process TOCTOU Re-Hash<br/>core/plugin_engine.py L260-L280<br/>(status='TAMPERED' + PLUGIN_SOURCE_TAMPERED on mismatch)"]

    subgraph CHILD["Child Process (ProcessPoolExecutor, max_workers=1)"]
        LIMITS["Unix setrlimit: 512 MB RAM | 30s CPU | 45s wall<br/>Output caps: 100,000 artifacts | 100 MB JSON"]
        P_MSG["Messaging:<br/>whatsapp_detector, whatsapp_parser,<br/>telegram_parser, sms_parser,<br/>instagram_parser, email_parser"]
        P_DEV["Device &amp; User:<br/>calllog_parser, contacts_parser,<br/>accounts_parser, installed_apps_parser"]
        P_ACT["Activity &amp; Media:<br/>chrome_history_parser,<br/>location_parser, media_scanner"]
    end

    VAL["artifact_validator.py<br/>validate_artifact_batch()"]
    DB_ART["case.db: derived_artifacts<br/>(output_path is always NULL)"]
    DB_RUN["case.db: plugin_runs<br/>(plugin_name, plugin_source_hash,<br/>status, artifacts_count, error_msg)"]
    MERKLE_A["seal.artifact_root + artifact_count"]
    MERKLE_B["seal.build_hash<br/>= SHA256(parser_version_manifest)"]

    DISC --> REHASH
    REHASH -->|"hash matches"| LIMITS
    VFS --> P_MSG & P_DEV & P_ACT
    LIMITS --> P_MSG & P_DEV & P_ACT
    P_MSG & P_DEV & P_ACT --> VAL
    VAL --> DB_ART
    REHASH -.->|"status='TAMPERED' if changed"| DB_RUN
    LIMITS --> DB_RUN
    DB_ART --> MERKLE_A
    DB_RUN --> MERKLE_B
    classDef cAtom   fill:#0c4a6e,stroke:#38bdf8,color:#f0f9ff
    classDef cEnv    fill:#334155,stroke:#94a3b8,color:#f8fafc
    classDef cCrypto fill:#4c1d95,stroke:#c084fc,color:#faf5ff
    classDef cSrc    fill:#1e3a8a,stroke:#60a5fa,color:#eff6ff
    classDef cBase   fill:#155e75,stroke:#22d3ee,color:#ecfeff
    classDef cPlug   fill:#115e59,stroke:#2dd4bf,color:#f0fdfa
    classDef cDb     fill:#312e81,stroke:#818cf8,color:#eef2ff
    classDef cProc   fill:#78350f,stroke:#fbbf24,color:#fffbeb
    classDef cExp    fill:#7f1d1d,stroke:#f87171,color:#fef2f2
    classDef cVer    fill:#14532d,stroke:#4ade80,color:#f0fdf4
    classDef cPass   fill:#166534,stroke:#22c55e,stroke-width:3px,color:#ffffff
    classDef cWarn   fill:#78350f,stroke:#f59e0b,color:#fef3c7
    classDef cTest   fill:#831843,stroke:#f472b6,color:#fdf2f8
    style CHILD fill:#042f2e,stroke:#14b8a6,stroke-width:2px,color:#ccfbf1
    class VFS cSrc
    class DISC,REHASH,LIMITS,P_MSG,P_DEV,P_ACT,VAL cPlug
    class DB_ART,DB_RUN cDb
    class MERKLE_A,MERKLE_B cExp
```

---

### 8. Timeline, Correlation & Report Data Flow Graph

**Sources:** `core/timeline.py` ([L1-L79](core/timeline.py#L1-L79)), `core/correlation.py` ([L1-L50](core/correlation.py#L1-L50)), `core/reporting/generator.py` ([L1-L326](core/reporting/generator.py#L1-L326)), `main.py` ([L141-L157](main.py#L141-L157))

> `CorrelationEngine.run_correlations()` returns results in memory — `main.py` does **not** write any correlation file, and `report.html` queries `case.db` directly.

```mermaid
flowchart LR
    DA["case.db: derived_artifacts"]
    CE["case.db: custody_events"]
    BF["case.db: baseline_files"]

    subgraph TL["TimelineEngine (core/timeline.py)"]
        TL_SORT["Deterministic sort:<br/>(timestamp, type, source, actor)"]
        TL_JSON["timeline.json"]
        TL_CSV["timeline.csv<br/>(details truncated to 500 chars)"]
    end

    subgraph CORR["CorrelationEngine (core/correlation.py)"]
        C_RUN["top_actors + activity_heatmap<br/>(in-memory dict only — NO file written)"]
    end

    subgraph REP["Report Generator (core/reporting/generator.py)"]
        R_HTML["report.html + report.html.sig<br/>(queries case.db directly)"]
    end

    MAN["manifest.json (SHA-256)"]

    DA --> TL_SORT
    TL_SORT --> TL_JSON & TL_CSV
    DA --> C_RUN
    DA & CE & BF --> R_HTML
    TL_JSON & TL_CSV & R_HTML --> MAN
    classDef cAtom   fill:#0c4a6e,stroke:#38bdf8,color:#f0f9ff
    classDef cEnv    fill:#334155,stroke:#94a3b8,color:#f8fafc
    classDef cCrypto fill:#4c1d95,stroke:#c084fc,color:#faf5ff
    classDef cSrc    fill:#1e3a8a,stroke:#60a5fa,color:#eff6ff
    classDef cBase   fill:#155e75,stroke:#22d3ee,color:#ecfeff
    classDef cPlug   fill:#115e59,stroke:#2dd4bf,color:#f0fdfa
    classDef cDb     fill:#312e81,stroke:#818cf8,color:#eef2ff
    classDef cProc   fill:#78350f,stroke:#fbbf24,color:#fffbeb
    classDef cExp    fill:#7f1d1d,stroke:#f87171,color:#fef2f2
    classDef cVer    fill:#14532d,stroke:#4ade80,color:#f0fdf4
    classDef cPass   fill:#166534,stroke:#22c55e,stroke-width:3px,color:#ffffff
    classDef cWarn   fill:#78350f,stroke:#f59e0b,color:#fef3c7
    classDef cTest   fill:#831843,stroke:#f472b6,color:#fdf2f8
    style TL   fill:#422006,stroke:#f59e0b,stroke-width:2px,color:#fef3c7
    style CORR fill:#422006,stroke:#fbbf24,stroke-width:2px,color:#fef3c7
    style REP  fill:#422006,stroke:#d97706,stroke-width:2px,color:#fef3c7
    class DA,CE,BF cDb
    class TL_SORT,TL_JSON,TL_CSV,C_RUN,R_HTML cProc
    class MAN cExp
```

---

### 9. End-to-End Case Lifecycle State Machine

**Source:** `main.py` ([L22-L174](main.py#L22-L174))

```mermaid
stateDiagram-v2
    [*] --> Initialized: init (prints SHA-256 fingerprint)
    Initialized --> EvidenceLinked: ingest
    EvidenceLinked --> Baselined: scan
    Baselined --> Parsed: run-plugins
    Parsed --> Processed: process
    Processed --> Reported: report
    Reported --> Exported: export
    Exported --> Verified: xtractr_verify.py verify

    note right of Initialized
        Creates keys/ &amp; case.db;
        logs CASE_INIT + ENVIRONMENT_HASH
    end note

    note right of EvidenceLinked
        Stores abspath in case_metadata.source_path
        (read-only, no copy made)
    end note

    note right of Exported
        DB sealed after TSA_REQUESTED —
        NO db.log_event() allowed after create_bundle()
    end note
    classDef cCrypto fill:#4c1d95,stroke:#c084fc,color:#faf5ff
    classDef cSrc    fill:#1e3a8a,stroke:#60a5fa,color:#eff6ff
    classDef cBase   fill:#155e75,stroke:#22d3ee,color:#ecfeff
    classDef cPlug   fill:#115e59,stroke:#2dd4bf,color:#f0fdfa
    classDef cProc   fill:#78350f,stroke:#fbbf24,color:#fffbeb
    classDef cExp    fill:#7f1d1d,stroke:#f87171,color:#fef2f2
    classDef cPass   fill:#166534,stroke:#22c55e,stroke-width:3px,color:#ffffff
    class Initialized cCrypto
    class EvidenceLinked cSrc
    class Baselined cBase
    class Parsed cPlug
    class Processed,Reported cProc
    class Exported cExp
    class Verified cPass
```

---

### 10. RFC 3161 Timestamping (TSA) Flow

**Sources:** `core/export.py` ([L39-L58](core/export.py#L39-L58), [L163-L177](core/export.py#L163-L177)), `core/tsa.py` ([L1-L108](core/tsa.py#L1-L108))

> `TSAClient.request_timestamp()` hashes its input bytes internally with SHA-256, so `core/export.py` passes the **raw finished `seal.json` bytes** (not a pre-computed digest). Any stale `seal_tsa.tsr` is deleted at the start of export, and `xtractr_verify.py` only reports token presence/size (it does **not** cryptographically verify the `.tsr`).

```mermaid
flowchart TD
    DEL["Start of create_bundle():<br/>Delete any stale seal_tsa.tsr"]
    LOG["Before DB snapshot:<br/>Log TSA_REQUESTED in custody_events"]
    SNAP["Snapshot DB &amp; compute Merkle roots<br/>(NO custody_events written after this point)"]
    SEAL["Write finished canonical seal.json bytes"]
    REQ["TSAClient().request_timestamp(seal_bytes)<br/>SHA-256(seal_bytes) -> ASN.1 DER TimeStampReq<br/>POST https://freetsa.org/tsr (timeout 15s)"]
    SAVE["HTTP 200 -> save seal_tsa.tsr<br/>&amp; include in manifest.json + ZIP"]
    MISS["Error / non-200 -> log warning<br/>Continue without seal_tsa.tsr"]
    VER["xtractr_verify.py Step 7:<br/>Presence &amp; byte size only<br/>(NOT cryptographically verified)"]

    DEL --> LOG --> SNAP --> SEAL --> REQ
    REQ -->|"HTTP 200"| SAVE --> VER
    REQ -->|"unavailable"| MISS --> VER
    classDef cAtom   fill:#0c4a6e,stroke:#38bdf8,color:#f0f9ff
    classDef cEnv    fill:#334155,stroke:#94a3b8,color:#f8fafc
    classDef cCrypto fill:#4c1d95,stroke:#c084fc,color:#faf5ff
    classDef cSrc    fill:#1e3a8a,stroke:#60a5fa,color:#eff6ff
    classDef cBase   fill:#155e75,stroke:#22d3ee,color:#ecfeff
    classDef cPlug   fill:#115e59,stroke:#2dd4bf,color:#f0fdfa
    classDef cDb     fill:#312e81,stroke:#818cf8,color:#eef2ff
    classDef cProc   fill:#78350f,stroke:#fbbf24,color:#fffbeb
    classDef cExp    fill:#7f1d1d,stroke:#f87171,color:#fef2f2
    classDef cVer    fill:#14532d,stroke:#4ade80,color:#f0fdf4
    classDef cPass   fill:#166534,stroke:#22c55e,stroke-width:3px,color:#ffffff
    classDef cWarn   fill:#78350f,stroke:#f59e0b,color:#fef3c7
    classDef cTest   fill:#831843,stroke:#f472b6,color:#fdf2f8
    class DEL,LOG,SNAP,SEAL,REQ,SAVE cExp
    class MISS cWarn
    class VER cVer
```

---

### 11. Test Suite & Verification Parity Graph

**Sources:** `tests/test_*.py` (15 files), `xtractr_verify.py` (`self_test_integrity_parity` [L918-L1025](xtractr_verify.py#L918-L1025)), `core/integrity.py`

```mermaid
flowchart TD
    CORE["core/integrity.py<br/>canonical_json()<br/>compute_merkle_root()<br/>compute_system_root()<br/>hash_artifact()"]
    VER["xtractr_verify.py<br/>Independent duplicated implementations"]
    PARITY["xtractr_verify.py self-test<br/>self_test_integrity_parity()"]

    CORE --> PARITY
    VER --> PARITY

    subgraph TESTS["Automated Test Suite (15 test_*.py files)"]
        T_CRYPTO["Crypto, Keys &amp; Signing:<br/>test_crypto.py<br/>test_key_encryption.py<br/>test_signing.py<br/>test_merkle.py"]
        T_LEDGER["DB &amp; Custody Ledger:<br/>test_database.py<br/>test_jsonl_ledger.py<br/>test_ledger.py"]
        T_SEC["Security, Tamper &amp; Phase 15:<br/>test_security_phase1.py<br/>test_toctou.py<br/>test_mutation.py<br/>test_phase15.py"]
        T_SYS["VFS, Accuracy, Determinism &amp; E2E:<br/>test_vfs.py<br/>test_benchmark.py<br/>test_determinism.py<br/>test_integration.py"]
    end

    T_CRYPTO -->|"signing, PEM encryption &amp; Merkle math"| CORE
    T_LEDGER -->|"SQLite + JSONL hash chains"| CORE
    T_SEC -->|"TOCTOU, pinning, unlisted files, tamper detection"| VER
    T_SYS -->|"VFS backends, 254 golden artifacts, determinism, CLI E2E"| CORE
    classDef cAtom   fill:#0c4a6e,stroke:#38bdf8,color:#f0f9ff
    classDef cEnv    fill:#334155,stroke:#94a3b8,color:#f8fafc
    classDef cCrypto fill:#4c1d95,stroke:#c084fc,color:#faf5ff
    classDef cSrc    fill:#1e3a8a,stroke:#60a5fa,color:#eff6ff
    classDef cBase   fill:#155e75,stroke:#22d3ee,color:#ecfeff
    classDef cPlug   fill:#115e59,stroke:#2dd4bf,color:#f0fdfa
    classDef cDb     fill:#312e81,stroke:#818cf8,color:#eef2ff
    classDef cProc   fill:#78350f,stroke:#fbbf24,color:#fffbeb
    classDef cExp    fill:#7f1d1d,stroke:#f87171,color:#fef2f2
    classDef cVer    fill:#14532d,stroke:#4ade80,color:#f0fdf4
    classDef cPass   fill:#166534,stroke:#22c55e,stroke-width:3px,color:#ffffff
    classDef cWarn   fill:#78350f,stroke:#f59e0b,color:#fef3c7
    classDef cTest   fill:#831843,stroke:#f472b6,color:#fdf2f8
    style TESTS fill:#3b0764,stroke:#ec4899,stroke-width:2px,color:#fce7f3
    class CORE cAtom
    class VER,PARITY cVer
    class T_CRYPTO,T_LEDGER,T_SEC,T_SYS cTest
```

---

### 12. End-to-End Architecture Graph (Init→ System → Verification)

Connects all 11 graphs into one complete blueprint — from atomic primitives (`canonical_json`, SHA-256 formulas, Merkle tree rules, and all 8 SQLite tables) through `init` → `ingest` → `scan` → `run-plugins` → `process` → `report` → `export` → independent verification (`xtractr_verify.py`) and the 15-file test suite.

```mermaid
flowchart TB
    %% ══════════════════════════════════════════════════════════════════════
    %% LAYER A — ATOMIC CRYPTO, SERIALIZATION & MERKLE PRIMITIVES
    %% ══════════════════════════════════════════════════════════════════════
    subgraph ATOM["A. Atomic Primitives (core/integrity.py &amp; core/time_provider.py)"]
        CJSON["canonical_json(obj):<br/>json.dumps(sort_keys=True, separators=(',',':'), ensure_ascii=True, default=str)"]
        MERKLE["compute_merkle_root(hashes):<br/>empty -> SHA256(b'EMPTY') | leaves = sorted(hashes)<br/>odd leaf duplicated (right=left) | parent = SHA256(left+right)"]
        SYSROOT["compute_system_root(artifact_root, log_root):<br/>SHA256(artifact_root + log_root)"]
        TIME["TimeProvider.now_ms(): UTC epoch ms (env TZ=UTC)"]
    end

    %% ══════════════════════════════════════════════════════════════════════
    %% LAYER B — DETERMINISTIC RUNTIME & MEASURED BOOT
    %% ══════════════════════════════════════════════════════════════════════
    subgraph ENV["B. Runtime Container &amp; Measured Boot (Dockerfile, main.py, core/environment.py)"]
        DOCKER["Dockerfile (python:3.13-slim, non-root user xtractr)<br/>ENTRYPOINT: python main.py<br/>PYTHONHASHSEED=0 | LC_ALL=C | TZ=UTC"]
        CLI["main.py CLI:<br/>init | ingest | scan | run-plugins | process | report | export"]
        MBOOT["compute_tool_hash():<br/>Walk core/*.py + plugins/*.py -> compute_merkle_root(file_hashes)<br/>Logged as ENVIRONMENT_HASH + stored in case_metadata"]
    end

    %% ══════════════════════════════════════════════════════════════════════
    %% LAYER C — IDENTITY & KEY LIFECYCLE (INIT)
    %% ══════════════════════════════════════════════════════════════════════
    subgraph CRYPTO["C. Identity &amp; Key Lifecycle (core/crypto.py — main.py init)"]
        PW["--passphrase CLI arg or interactive getpass prompt"]
        KEYGEN["Ed25519 Keypair Generation"]
        PRIV["keys/investigator.pem<br/>PKCS8 PEM + BestAvailableEncryption (chmod 0600)"]
        PUB["keys/investigator.pub<br/>SubjectPublicKeyInfo PEM"]
        CERT["keys/investigator.crt<br/>Self-signed X.509 (5-yr validity, CN=Forensic Investigator)"]
        FP_HEX["Out-of-Band Fingerprint Pin:<br/>SHA-256(DER SPKI bytes)<br/>Printed by main.py init"]
    end

    %% ══════════════════════════════════════════════════════════════════════
    %% LAYER D — EXTERNAL EVIDENCE & READ-ONLY VFS (INGEST)
    %% ══════════════════════════════════════════════════════════════════════
    subgraph SRC["D. External Evidence Source &amp; VFS (core/ingest.py — main.py ingest)"]
        RAW["External Directory / .zip / .tar / .dd / .raw / .img / .e01<br/>(NEVER copied into case dir or exported ZIP)"]
        VFS["get_vfs(source_path):<br/>DirectoryVFS | ArchiveVFS | TskVFS"]
        META_SRC["case_metadata.source_path = abspath(source)"]
    end

    %% ══════════════════════════════════════════════════════════════════════
    %% LAYER E — BASELINE SNAPSHOT (SCAN)
    %% ══════════════════════════════════════════════════════════════════════
    subgraph BASE["E. Integrity Baseline (core/baseline.py — main.py scan)"]
        WALK["vfs.walk('') -> path, stat(size, mtime)"]
        FHASH["hash_file(stream) -> SHA-256 hex (64KB chunks)"]
        B_ERR["On read/stat error: log BASELINE_ERROR"]
    end

    %% ══════════════════════════════════════════════════════════════════════
    %% LAYER F — PROCESS-ISOLATED PLUGINS (RUN-PLUGINS)
    %% ══════════════════════════════════════════════════════════════════════
    subgraph PLUG["F. Process-Isolated Plugin Engine (core/plugin_engine.py — main.py run-plugins)"]
        DISC["Sorted discovery (13 plugins) -> SHA-256 saved in _plugin_hashes"]
        REHASH["Parent-Process TOCTOU Re-Hash (L260-L280):<br/>mismatch -> status='TAMPERED' + PLUGIN_SOURCE_TAMPERED"]
        WORKER["Child Process (ProcessPoolExecutor, max_workers=1):<br/>Unix setrlimit: 512 MB RAM | 30s CPU | 45s wall<br/>Caps: 100,000 artifacts | 100 MB JSON"]
        P_MSG["Messaging (6): whatsapp_detector (ENCRYPTED_DB) | whatsapp_parser<br/>telegram_parser | sms_parser (SMS/MMS) | instagram_parser | email_parser"]
        P_DEV["Device &amp; User (4): calllog_parser (CALL_LOG) | contacts_parser (CONTACT)<br/>accounts_parser (ACCOUNT) | installed_apps_parser (INSTALLED_APP)"]
        P_ACT["Activity &amp; Media (3): chrome_history_parser (WEB_HISTORY/WEB_DOWNLOAD)<br/>location_parser | media_scanner (MEDIA + EXIF/GPS)"]
        VAL["core/artifact_validator.py: validate_artifact_batch()<br/>+ plugin.get_reference_hash(vfs, source_path)"]
    end

    %% ══════════════════════════════════════════════════════════════════════
    %% LAYER G — SQLITE CASE DATABASE (8 TABLES) + DUAL JSONL LEDGER
    %% ══════════════════════════════════════════════════════════════════════
    subgraph DB["G. Case Database (case.db — 8 Tables) &amp; Dual Ledger (core/database.py)"]
        T_META[("case_metadata<br/>(key, value)")]
        T_PROF[("investigator_profile<br/>(id, name, agency, public_key_pem, created_at)")]
        T_REG[("plugin_registry<br/>(name, version, description, enabled)")]
        T_AUDIT[("audit_seals<br/>(id, seal_type, timestamp_utc, merkle_root, signature_hex, snapshot_json)")]
        T_BASE[("baseline_files<br/>(id, path, size, mtime, sha256)")]
        T_ART[("derived_artifacts<br/>(execution_id, artifact_type, source_path, sha256,<br/>plugin_name, plugin_version, timestamp_utc, details, actor; output_path=NULL)")]
        T_RUN[("plugin_runs<br/>(execution_id, plugin_name, plugin_source_hash,<br/>start_time, end_time, status, artifacts_count, error_msg)")]
        T_LOG[("custody_events<br/>GENESIS_HASH_0000...0000 -> prev_event_hash -> this_event_hash<br/>this_event_hash = SHA256(ts|action|details|source_hash|prev_hash|actor)")]
        JSONL["case_custody_ledger.jsonl<br/>(append-only twin, flush + os.fsync)"]
        CHAIN_SEQ["Event Order:<br/>CASE_INIT -> ENVIRONMENT_HASH -> EVIDENCE_ACQUIRED -> BASELINE_COMPLETE<br/>-> [error events] -> PROCESSING_COMPLETE -> REPORT_GENERATED<br/>-> TOCTOU_VERIFIED -> TSA_REQUESTED"]
    end

    %% ══════════════════════════════════════════════════════════════════════
    %% LAYER H — TIMELINE, CORRELATION & REPORTING (PROCESS + REPORT)
    %% ══════════════════════════════════════════════════════════════════════
    subgraph PROC["H. Processing &amp; Reporting (main.py process &amp; report)"]
        TL["core/timeline.py: TimelineEngine<br/>Deterministic sort: (timestamp, type, source, actor)"]
        TL_OUT["timeline.json + timeline.csv<br/>(CSV details truncated to 500 chars)"]
        CORR["core/correlation.py: CorrelationEngine<br/>top_actors + activity_heatmap (in-memory dict only — NO file written)"]
        REP["core/reporting/generator.py<br/>Queries derived_artifacts, custody_events, baseline_files -> report.html"]
    end

    %% ══════════════════════════════════════════════════════════════════════
    %% LAYER I — EXPORT, FAIL-CLOSED TOCTOU, MERKLE SEAL & TSA
    %% ══════════════════════════════════════════════════════════════════════
    subgraph EXP["I. Export, Fail-Closed TOCTOU, Seal &amp; TSA (core/export.py + core/tsa.py)"]
        RM_TSR["Delete any stale seal_tsa.tsr"]
        TOCTOU["Fail-Closed Pre-Export Guard:<br/>1. Abort if BASELINE_ERROR count > 0<br/>2. Abort if source_path missing or VFS fails<br/>3. check_drift(vfs, db): 0 modified, 0 missing, 0 new<br/>(any failure -> TOCTOU_TAMPER_DETECTED, Exit 10)"]
        SNAP["Read-Only DB Snapshot<br/>(NO custody_events written after TSA_REQUESTED)"]
        MR_E["evidence_root = Merkle(baseline_files.sha256 ORDER BY path)"]
        MR_A["artifact_root = Merkle(hash_artifact(derived_artifacts ORDER BY id))"]
        MR_L["log_root = Merkle(SHA256(canonical_json(custody_events ORDER BY id)))"]
        MR_S["system_root = SHA256(artifact_root + log_root)"]
        BLD["build_hash = SHA256(canonical_json(parser_version_manifest))"]
        SEAL["seal.json (SCHEMA_VERSION=3.0.0, TOOL_VERSION=1.1.0, algorithm=SHA256):<br/>system_root, artifact_root, log_root, evidence_root, case_id, execution_id,<br/>investigator_fingerprint, parser_version_manifest, build_hash, timestamp_utc,<br/>artifact_count, log_entry_count, baseline_file_count + Base64 Ed25519 signature"]
        TSA["TSAClient().request_timestamp(seal_bytes):<br/>SHA256(seal_bytes) -> ASN.1 DER TimeStampReq<br/>POST https://freetsa.org/tsr (15s timeout) -> seal_tsa.tsr (optional)"]
        SIGS["Detached Hex Ed25519 .sig Files:<br/>case.db.sig | seal.json.sig | report.html.sig | case_custody_ledger.jsonl.sig"]
        MAN["manifest.json (case_id, created_at, files SHA-256 map)<br/>+ manifest.json.sig (hex Ed25519)"]
        ZIP["Exported Bundle:<br/>&lt;case_id&gt;_xtractr_bundle_&lt;ts&gt;.zip<br/>(NO raw evidence payload inside)"]
    end

    %% ══════════════════════════════════════════════════════════════════════
    %% LAYER J — INDEPENDENT STRICT VERIFIER
    %% ══════════════════════════════════════════════════════════════════════
    subgraph VER["J. Independent Verification (xtractr_verify.py)"]
        V0["0. Resolve pubkey (--pub-key / --cert / auto-detect)<br/>1. Require case.db &amp; seal.json (Exit 1)<br/>2. PRAGMA integrity_check == 'ok' (Exit 1)"]
        V_PIN["2b. Signer Pin Check:<br/>--expect-fingerprint match -> Authenticated<br/>--allow-unpinned -> Unauthenticated warning<br/>neither or mismatch -> Exit 11"]
        V_REQ["3. Require manifest.json, report.html, JSONL (Exit 10)<br/>Require manifest/case.db/seal/report .sig (Exit 11)"]
        V_MAN["3a-b. Verify manifest.json.sig (Exit 11)<br/>Verify all manifest SHA-256 hashes (Exit 10)<br/>Strict walk: reject ANY unlisted file incl. keys/ &amp; exports/<br/>(--working-case skips top-level keys/ &amp; exports/)"]
        V_SIG["4. Verify case.db.sig, seal.json.sig, report.html.sig (Exit 11)"]
        V_LED["5-5b. Verify SQLite custody hash chain (Exit 10)<br/>Cross-check JSONL vs SQLite all 7 fields (Exit 14)"]
        V_SEAL["6. verify_merkle_seal():<br/>schema_version (12) | artifact/log/system/evidence roots &amp; counts (10) |<br/>investigator_fingerprint (11) | build_hash (13) | seal signature (11)"]
        V_TSA["7. seal_tsa.tsr presence &amp; byte-size notice<br/>(NOT cryptographically verified)"]
        OUT_OK(["Exit 0: VERIFICATION SUCCESSFUL<br/>or INTERNALLY CONSISTENT; SIGNER UNAUTHENTICATED"])
    end

    %% ══════════════════════════════════════════════════════════════════════
    %% LAYER K — VERIFICATION ASSURANCE & TEST SUITE
    %% ══════════════════════════════════════════════════════════════════════
    subgraph TST["K. Verification Parity &amp; Automated Test Suite (15 Files, 90 Tests)"]
        PARITY["xtractr_verify.py self-test (14 parity checks vs core/integrity.py)"]
        SUITE["Crypto/Merkle: test_crypto, test_key_encryption, test_signing, test_merkle<br/>Ledger/DB: test_database, test_jsonl_ledger, test_ledger<br/>Security/Tamper: test_security_phase1, test_toctou, test_mutation, test_phase15<br/>System/E2E: test_vfs, test_benchmark (254 golden artifacts), test_determinism, test_integration"]
    end

    %% ── CONNECTIONS ────────────────────────────────────────────────────────
    DOCKER --> CLI
    CLI -->|"init"| KEYGEN & MBOOT
    PW --> KEYGEN --> PRIV & PUB & CERT
    PUB --> FP_HEX
    MBOOT --> CHAIN_SEQ

    CLI -->|"ingest"| META_SRC
    RAW -.->|"read-only"| VFS
    META_SRC --> VFS

    CLI -->|"scan"| WALK --> FHASH --> T_BASE
    WALK -.->|"on error"| B_ERR --> CHAIN_SEQ

    CLI -->|"run-plugins"| DISC --> REHASH --> WORKER
    WORKER --> P_MSG & P_DEV & P_ACT --> VAL --> T_ART
    VFS --> P_MSG & P_DEV & P_ACT
    REHASH & WORKER --> T_RUN
    REHASH -.->|"on tamper"| CHAIN_SEQ

    CLI -->|"process"| TL --> TL_OUT
    T_ART --> TL & CORR
    CLI -->|"report"| REP
    T_ART & T_LOG & T_BASE --> REP

    CHAIN_SEQ --> T_LOG & JSONL
    T_LOG <-->|"exact twin"| JSONL
    T_META & T_PROF & T_REG & T_AUDIT -.-> T_LOG

    CLI -->|"export"| RM_TSR --> TOCTOU
    T_BASE & VFS & B_ERR --> TOCTOU
    TOCTOU -->|"pass"| CHAIN_SEQ
    CHAIN_SEQ --> SNAP
    CJSON & MERKLE & SYSROOT & TIME -.-> MR_E & MR_A & MR_L & MR_S & BLD & SEAL
    T_BASE --> MR_E
    T_ART --> MR_A
    T_LOG --> MR_L
    MR_A & MR_L --> MR_S
    T_RUN --> BLD
    MR_E & MR_A & MR_L & MR_S & BLD & FP_HEX --> SEAL
    PRIV -->|"Ed25519 sign"| SEAL & SIGS & MAN
    SEAL -->|"raw seal.json bytes"| TSA
    SEAL & T_LOG & T_BASE & REP & JSONL -.-> SIGS
    SIGS & TL_OUT & TSA & PUB & CERT & JSONL & REP & T_LOG & SEAL --> MAN --> ZIP

    ZIP -->|"unzipped bundle"| V0
    FP_HEX -.->|"out-of-band"| V_PIN
    V0 --> V_PIN --> V_REQ --> V_MAN --> V_SIG --> V_LED --> V_SEAL --> V_TSA --> OUT_OK

    PARITY -.->|"checks math parity"| V_SEAL
    SUITE -.->|"exercises A–J in Linux Docker"| OUT_OK

    %% ── COLOR PALETTE (HIGH-CONTRAST FOR LIGHT & DARK GITHUB THEMES) ───────
    style ATOM   fill:#0f172a,stroke:#38bdf8,stroke-width:2px,color:#e0f2fe
    style ENV    fill:#1e293b,stroke:#64748b,stroke-width:2px,color:#f1f5f9
    style CRYPTO fill:#2e1065,stroke:#a855f7,stroke-width:2px,color:#f3e8ff
    style SRC    fill:#172554,stroke:#3b82f6,stroke-width:2px,color:#dbeafe
    style BASE   fill:#083344,stroke:#06b6d4,stroke-width:2px,color:#cffafe
    style PLUG   fill:#042f2e,stroke:#14b8a6,stroke-width:2px,color:#ccfbf1
    style DB     fill:#1e1b4b,stroke:#6366f1,stroke-width:2px,color:#e0e7ff
    style PROC   fill:#422006,stroke:#f59e0b,stroke-width:2px,color:#fef3c7
    style EXP    fill:#450a0a,stroke:#ef4444,stroke-width:2px,color:#fee2e2
    style VER    fill:#052e16,stroke:#22c55e,stroke-width:2px,color:#dcfce7
    style TST    fill:#3b0764,stroke:#ec4899,stroke-width:2px,color:#fce7f3

    classDef cAtom   fill:#0c4a6e,stroke:#38bdf8,color:#f0f9ff
    classDef cEnv    fill:#334155,stroke:#94a3b8,color:#f8fafc
    classDef cCrypto fill:#4c1d95,stroke:#c084fc,color:#faf5ff
    classDef cSrc    fill:#1e3a8a,stroke:#60a5fa,color:#eff6ff
    classDef cBase   fill:#155e75,stroke:#22d3ee,color:#ecfeff
    classDef cPlug   fill:#115e59,stroke:#2dd4bf,color:#f0fdfa
    classDef cDb     fill:#312e81,stroke:#818cf8,color:#eef2ff
    classDef cProc   fill:#78350f,stroke:#fbbf24,color:#fffbeb
    classDef cExp    fill:#7f1d1d,stroke:#f87171,color:#fef2f2
    classDef cVer    fill:#14532d,stroke:#4ade80,color:#f0fdf4
    classDef cPass   fill:#166534,stroke:#22c55e,stroke-width:3px,color:#ffffff
    classDef cTest   fill:#831843,stroke:#f472b6,color:#fdf2f8

    class CJSON,MERKLE,SYSROOT,TIME cAtom
    class DOCKER,CLI,MBOOT cEnv
    class PW,KEYGEN,PRIV,PUB,CERT,FP_HEX cCrypto
    class RAW,VFS,META_SRC cSrc
    class WALK,FHASH,B_ERR cBase
    class DISC,REHASH,WORKER,P_MSG,P_DEV,P_ACT,VAL cPlug
    class T_META,T_PROF,T_REG,T_AUDIT,T_BASE,T_ART,T_RUN,T_LOG,JSONL,CHAIN_SEQ cDb
    class TL,TL_OUT,CORR,REP cProc
    class RM_TSR,TOCTOU,SNAP,MR_E,MR_A,MR_L,MR_S,BLD,SEAL,TSA,SIGS,MAN,ZIP cExp
    class V0,V_PIN,V_REQ,V_MAN,V_SIG,V_LED,V_SEAL,V_TSA cVer
    class OUT_OK cPass
    class PARITY,SUITE cTest
```
