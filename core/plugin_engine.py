"""
XtractR Plugin Engine — Process-Isolated Execution

Enforces:
  INV-002: Deterministic ordering (sorted plugin discovery + execution)
  INV-004: Schema validation (artifact_validator)  
  INV-005: Provenance traceability (execution_id, plugin source hash)
  INV-006: No silent failure (all errors → custody_events)

Phase 2: ProcessPoolExecutor with resource.setrlimit() for memory + CPU caps.
"""
import os
import sys
import platform
import importlib
import logging
import time
import json
import uuid
import hashlib
import multiprocessing
import ast
import difflib
import ctypes
from ctypes import wintypes
from queue import Empty as QueueEmpty
from concurrent.futures import TimeoutError as FuturesTimeoutError
from typing import List, Dict, Type, Tuple, Any, Optional, Iterable, Set
from .plugin_interface import BasePlugin, Artifact
from .artifact_validator import validate_artifact_batch
from .vfs.base import BaseVFS
from .database import CaseDatabase
from .time_provider import TimeProvider

logger = logging.getLogger("xtractr.engine")

MAX_MEMORY_BYTES = 512 * 1024 * 1024   # 512 MB
MAX_CPU_SECONDS = 30                    # 30s CPU time
MAX_WALL_SECONDS = 45                   # 45s wall clock (allows for I/O wait beyond CPU)
MAX_ARTIFACT_COUNT = 100_000            # Per plugin
MAX_OUTPUT_BYTES = 100 * 1024 * 1024    # 100 MB cumulative artifact details size

_WINDOWS_JOB_HANDLE = None


class ResourceLimitError(RuntimeError):
    """The worker could not establish configured OS resource limits."""


class _IoCounters(ctypes.Structure):
    _fields_ = [(name, ctypes.c_ulonglong) for name in (
        "ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
        "ReadTransferCount", "WriteTransferCount", "OtherTransferCount")]


class _BasicLimitInfo(ctypes.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", ctypes.c_longlong),
        ("PerJobUserTimeLimit", ctypes.c_longlong),
        ("LimitFlags", wintypes.DWORD),
        ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t),
        ("ActiveProcessLimit", wintypes.DWORD),
        ("Affinity", ctypes.c_size_t),
        ("PriorityClass", wintypes.DWORD),
        ("SchedulingClass", wintypes.DWORD),
    ]


class _ExtendedLimitInfo(ctypes.Structure):
    _fields_ = [
        ("BasicLimitInformation", _BasicLimitInfo),
        ("IoInfo", _IoCounters),
        ("ProcessMemoryLimit", ctypes.c_size_t),
        ("JobMemoryLimit", ctypes.c_size_t),
        ("PeakProcessMemoryUsed", ctypes.c_size_t),
        ("PeakJobMemoryUsed", ctypes.c_size_t),
    ]


def _apply_windows_job_limits():
    """Apply CPU/memory limits. This is not filesystem or network isolation."""
    global _WINDOWS_JOB_HANDLE
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateJobObjectW.argtypes = [wintypes.LPVOID, wintypes.LPCWSTR]
    kernel32.CreateJobObjectW.restype = wintypes.HANDLE
    kernel32.SetInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int,
                                                 wintypes.LPVOID, wintypes.DWORD]
    kernel32.SetInformationJobObject.restype = wintypes.BOOL
    kernel32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
    kernel32.AssignProcessToJobObject.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL
    kernel32.GetCurrentProcess.argtypes = []
    kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    job = kernel32.CreateJobObjectW(None, None)
    if not job:
        raise ResourceLimitError(f"CreateJobObjectW failed: {ctypes.get_last_error()}")
    info = _ExtendedLimitInfo()
    # JOB_OBJECT_LIMIT_PROCESS_TIME | PROCESS_MEMORY | JOB_MEMORY | KILL_ON_JOB_CLOSE
    info.BasicLimitInformation.LimitFlags = 0x0002 | 0x0100 | 0x0200 | 0x2000
    info.BasicLimitInformation.PerProcessUserTimeLimit = MAX_CPU_SECONDS * 10_000_000
    info.ProcessMemoryLimit = MAX_MEMORY_BYTES
    info.JobMemoryLimit = MAX_MEMORY_BYTES
    if not kernel32.SetInformationJobObject(job, 9, ctypes.byref(info), ctypes.sizeof(info)):
        code = ctypes.get_last_error()
        kernel32.CloseHandle(job)
        raise ResourceLimitError(f"SetInformationJobObject failed: {code}")
    if not kernel32.AssignProcessToJobObject(job, kernel32.GetCurrentProcess()):
        code = ctypes.get_last_error()
        kernel32.CloseHandle(job)
        raise ResourceLimitError(f"AssignProcessToJobObject failed: {code}")
    # Keep the job alive for the worker lifetime; closing it kills the worker.
    _WINDOWS_JOB_HANDLE = job


def _plugin_process_entry(result_queue, *worker_args):
    try:
        result_queue.put((True, _run_plugin_isolated(*worker_args)))
    except BaseException as exc:
        result_queue.put((False, f"{type(exc).__name__}: {exc}"))


def _apply_resource_limits():
    """
    Apply CPU/memory resource limits in the child process on Windows or Unix.
    This does not contain filesystem or network access.
    """
    if platform.system() == "Windows":
        _apply_windows_job_limits()
        return
    
    try:
        import resource
        # Memory limit (virtual memory)
        resource.setrlimit(resource.RLIMIT_AS, (MAX_MEMORY_BYTES, MAX_MEMORY_BYTES))
        # CPU time limit
        resource.setrlimit(resource.RLIMIT_CPU, (MAX_CPU_SECONDS, MAX_CPU_SECONDS + 5))
    except (ImportError, ValueError, OSError) as e:
        # Fail closed when even the declared CPU/memory limits cannot be applied.
        raise ResourceLimitError(f"Unix resource limits could not be applied: {e}") from e


def _run_plugin_isolated(
    plugin_module_name: str,
    plugin_class_name: str,
    source_path: str,
    context: Dict[str, Any],
    plugin_dir: str,
    expected_hash: str,
    filepath: str
) -> Dict[str, Any]:
    """
    Worker function executed in a child process.
    Reconstructs VFS, instantiates plugin, runs parse(), returns results.
    """
    _apply_resource_limits()
    
    result = {
        "status": "ERROR",
        "artifacts": [],
        "error_msg": "",
        "artifact_count": 0,
        "cumulative_bytes": 0,
        "errors": []
    }
    
    try:
        # TOCTOU protection: verify hash inside child process before import
        h = hashlib.sha256()
        with open(filepath, "rb") as f:
            while True:
                chunk = f.read(65536)
                if not chunk:
                    break
                h.update(chunk)
        current_hash = h.hexdigest()
        
        if current_hash != expected_hash:
            result["status"] = "TAMPERED"
            result["error_msg"] = "Plugin source file modified since discovery"
            return result

        # Ensure plugin directory is importable
        parent_dir = os.path.dirname(plugin_dir)
        if parent_dir not in sys.path:
            sys.path.insert(0, parent_dir)
        
        # Import plugin module and find the class
        module = importlib.import_module(plugin_module_name)
        plugin_cls = getattr(module, plugin_class_name)
        
        # Reconstruct VFS in child process (VFS objects are not picklable)
        from core.ingest import get_vfs
        vfs = get_vfs(source_path)
        
        # Instantiate and run
        plugin = plugin_cls()
        
        if not plugin.can_parse(vfs):
            result["status"] = "SKIPPED"
            return result
        
        artifacts = plugin.parse(vfs, context)
        
        if not isinstance(artifacts, list):
            result["status"] = "ERROR"
            result["error_msg"] = "Plugin returned invalid type (expected list)"
            return result
        
        # Capture internal plugin errors
        result["errors"] = getattr(plugin, "errors", [])
        
        # Enforce output size limits
        serialized_artifacts = []
        cumulative_bytes = 0
        
        for i, art in enumerate(artifacts):
            if i >= MAX_ARTIFACT_COUNT:
                result["status"] = "RESOURCE_LIMIT"
                result["error_msg"] = f"Exceeded MAX_ARTIFACT_COUNT ({MAX_ARTIFACT_COUNT})"
                break
            
            if not getattr(art, "reference_hash", None) or art.reference_hash == "UNKNOWN":
                art.reference_hash = plugin.get_reference_hash(vfs, art.source_path)
            
            art_dict = art.to_dict()
            art_bytes = len(json.dumps(art_dict, default=str))
            cumulative_bytes += art_bytes
            
            if cumulative_bytes > MAX_OUTPUT_BYTES:
                result["status"] = "RESOURCE_LIMIT"
                result["error_msg"] = f"Exceeded MAX_OUTPUT_BYTES ({MAX_OUTPUT_BYTES})"
                break
            
            serialized_artifacts.append(art_dict)
        
        if result["status"] not in ("RESOURCE_LIMIT",):
            result["status"] = "SUCCESS"
        
        result["artifacts"] = serialized_artifacts
        result["artifact_count"] = len(serialized_artifacts)
        result["cumulative_bytes"] = cumulative_bytes
        
    except MemoryError:
        result["status"] = "RESOURCE_LIMIT"
        result["error_msg"] = "MemoryError: exceeded memory limit"
    except Exception as e:
        result["status"] = "ERROR"
        result["error_msg"] = f"{type(e).__name__}: {str(e)}"
    
    return result


def _deserialize_artifacts(artifact_dicts: List[Dict]) -> List[Artifact]:
    """Reconstruct Artifact objects from serialized dicts."""
    artifacts = []
    for d in artifact_dicts:
        try:
            art = Artifact(
                artifact_id=d.get("artifact_id", ""),
                artifact_type=d.get("artifact_type", ""),
                source_path=d.get("source_path", ""),
                timestamp_utc=d.get("timestamp_utc", 0),
                parser_name=d.get("parser_name", ""),
                parser_version=d.get("parser_version", ""),
                actor=d.get("actor", ""),
                details=d.get("details", {}),
                reference_hash=d.get("reference_hash"),
                confidence=d.get("confidence", 1.0)
            )
            artifacts.append(art)
        except Exception:
            pass  # Malformed dict — will be caught by validator
    return artifacts


# Built-in curated extraction profiles for fast, repeatable workflows.
PLUGIN_PROFILES: Dict[str, Dict[str, Any]] = {
    "all": {
        "description": "Execute every discovered plugin (default full pipeline).",
    },
    "quick-mobile": {
        "description": "Fast mobile triage (comms, browsers, accounts, apps, calendar, downloads).",
        "platforms": ["mobile"],
        "fast_only": True,
    },
    "full-mobile": {
        "description": "All Android and iOS parsers, media, location, and mobile carving.",
        "platforms": ["mobile"],
    },
    "android-comms": {
        "description": "Android messaging, call logs, and contacts only.",
        "include": ["sms", "calls", "contacts", "whatsapp", "whatsapp-detect", "telegram", "signal", "instagram"],
    },
    "browsers": {
        "description": "All browser history, cookies, autofill, bookmarks, and downloads parsers.",
        "categories": ["browser"],
    },
    "windows-ir": {
        "description": "Windows incident response (EVTX, Registry, Chromium, docs, secrets, YARA).",
        "include": ["windows", "chrome", "chromium-deep", "mailbox-doc", "secrets", "yara"],
    },
    "cloud-linux": {
        "description": "Cloud audit trails (M365/GCP), Linux logs, documents, and secret scanning.",
        "include": ["linux-cloud", "mailbox-doc", "secrets"],
    },
    "network-mem": {
        "description": "Network captures (PCAP/NetFlow), memory dumps, and raw IOC carving.",
        "include": ["pcap", "memory", "bulk-carve"],
    },
    "deep-carve": {
        "description": "Deep binary carving (SQLite, bulk IOCs, memory, media, secrets, YARA).",
        "include": ["sqlite-carve", "bulk-carve", "memory", "media", "secrets", "yara"],
    },
    "security-triage": {
        "description": "Threat & exposure scan (MVT, YARA, secrets, Windows, Linux/Cloud logs).",
        "include": ["mvt", "yara", "secrets", "windows", "linux-cloud"],
    },
}

# Zero-trust filename/extension sniffer mapping used by `--auto` mode.
_AUTO_FILENAME_MAP: Dict[str, Tuple[str, ...]] = {
    "mmssms.db": ("sms",),
    "contacts2.db": ("contacts", "calls"),
    "calllog.db": ("calls",),
    "msgstore.db": ("whatsapp", "whatsapp-detect"),
    "wa.db": ("whatsapp",),
    "cache4.db": ("telegram",),
    "signal.db": ("signal",),
    "browser2.db": ("aosp-browser",),
    "history": ("chrome",),
    "cookies": ("chromium-deep",),
    "web data": ("chromium-deep",),
    "login data": ("chromium-deep",),
    "bookmarks": ("chromium-deep",),
    "accounts.db": ("accounts",),
    "downloads.db": ("downloads",),
    "calendar.db": ("calendar",),
    "packages.xml": ("apps",),
    "packages.list": ("apps",),
    "sms.db": ("ios",),
    "callhistory.storedata": ("ios",),
    "addressbook.sqlitedb": ("ios",),
    "manifest.db": ("ios",),
    "auth.log": ("linux-cloud",),
    "secure": ("linux-cloud",),
    "syslog": ("linux-cloud",),
    ".bash_history": ("linux-cloud",),
    "bash_history": ("linux-cloud",),
    "sam": ("windows",),
    "system": ("windows",),
    "software": ("windows",),
    "security": ("windows",),
    "ntuser.dat": ("windows",),
    "usrclass.dat": ("windows",),
    "amcache.hve": ("windows",),
}

_AUTO_EXT_MAP: Tuple[Tuple[Tuple[str, ...], Tuple[str, ...]], ...] = (
    ((".evtx", ".evtx.xml"), ("windows",)),
    ((".pcap", ".pcapng", ".cap"), ("pcap",)),
    ((".mem", ".vmem", ".dmp"), ("memory",)),
    ((".bin", ".raw", ".dd", ".img", ".dump"), ("sqlite-carve", "bulk-carve")),
    ((".eml", ".mbox", ".pst", ".ost", ".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm", ".pdf"), ("mailbox-doc",)),
    ((".eml",), ("email",)),
    ((".jpg", ".jpeg", ".png", ".gif", ".mp4", ".mov", ".wav", ".mp3"), ("media",)),
    ((".crypt14", ".crypt15", ".crypt12"), ("whatsapp-detect",)),
    ((".env", ".pem", ".ini", ".cfg", ".conf", ".properties", ".yaml", ".yml"), ("secrets",)),
    ((".apk", ".dex", ".so", ".elf", ".exe", ".dll"), ("yara",)),
)


def _normalize_tokens(values: Optional[Iterable[str]]) -> List[str]:
    """Flatten comma-separated lists and normalize tokens to lowercase stripped strings."""
    if not values:
        return []
    out: List[str] = []
    for val in values:
        if not val:
            continue
        for part in str(val).split(","):
            tok = part.strip().lower()
            if tok and tok not in out:
                out.append(tok)
    return out


def _ast_extract_value(node: ast.AST) -> Any:
    """Safely extract literal string or list/tuple of strings from an AST node."""
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, (ast.List, ast.Tuple)):
        items = []
        for elt in node.elts:
            v = _ast_extract_value(elt)
            if isinstance(v, str):
                items.append(v)
        return items
    return None


def load_profile_file(profile_path: str) -> Dict[str, Any]:
    """Load a custom plugin selection profile from a JSON file."""
    with open(profile_path, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, dict):
        raise ValueError("Profile file must contain a JSON object")
    allowed = {"name", "description", "platforms", "categories", "tags", "include", "exclude", "exclude_categories", "fast_only"}
    return {k: v for k, v in data.items() if k in allowed}


def _static_discover_plugin(filepath: str) -> Optional[Dict[str, Any]]:
    """Statically parse a plugin file using AST to extract plugin metadata safely."""
    try:
        with open(filepath, "r", encoding="utf-8") as f:
            node = ast.parse(f.read(), filename=filepath)

        stem = os.path.splitext(os.path.basename(filepath))[0].lower()

        for child in node.body:
            if isinstance(child, ast.ClassDef):
                meta: Dict[str, Any] = {}
                for sub in child.body:
                    if isinstance(sub, ast.Assign):
                        for target in sub.targets:
                            if isinstance(target, ast.Name) and target.id in (
                                "ID", "NAME", "VERSION", "DESCRIPTION",
                                "PLATFORMS", "CATEGORY", "TAGS", "COST",
                            ):
                                val = _ast_extract_value(sub.value)
                                if val is not None:
                                    meta[target.id] = val

                if "NAME" in meta:
                    raw_platforms = meta.get("PLATFORMS") or ["cross-platform"]
                    if isinstance(raw_platforms, str):
                        raw_platforms = [raw_platforms]
                    raw_tags = meta.get("TAGS") or []
                    if isinstance(raw_tags, str):
                        raw_tags = [raw_tags]
                    raw_id = str(meta.get("ID") or stem).strip().lower()
                    return {
                        "ID": raw_id,
                        "class_name": child.name,
                        "NAME": str(meta["NAME"]),
                        "VERSION": str(meta.get("VERSION") or "1.0.0"),
                        "DESCRIPTION": str(meta.get("DESCRIPTION") or ""),
                        "PLATFORMS": [str(p).strip().lower() for p in raw_platforms],
                        "CATEGORY": str(meta.get("CATEGORY") or "general").strip().lower(),
                        "TAGS": [str(t).strip().lower() for t in raw_tags],
                        "COST": str(meta.get("COST") or "fast").strip().lower(),
                    }
    except Exception as e:
        logger.error(f"AST parsing failed for {filepath}: {e}")
    return None


class PluginInfo:
    """Lightweight metadata class for discovered plugins."""
    def __init__(
        self,
        name: str,
        version: str,
        class_name: str,
        module_name: str,
        filepath: str,
        plugin_id: str = "",
        description: str = "",
        platforms: Optional[List[str]] = None,
        category: str = "general",
        tags: Optional[List[str]] = None,
        cost: str = "fast",
    ):
        self.ID = (plugin_id or os.path.splitext(os.path.basename(filepath))[0]).lower()
        self.NAME = name
        self.VERSION = version
        self.DESCRIPTION = description
        self.PLATFORMS = [p.lower() for p in (platforms or ["cross-platform"])]
        self.CATEGORY = category.lower()
        self.TAGS = [t.lower() for t in (tags or [])]
        self.COST = cost.lower()
        self.class_name = class_name
        self.module_name = module_name
        self.filepath = filepath
        self.stem = os.path.splitext(os.path.basename(filepath))[0].lower()

    def matches_token(self, token: str) -> bool:
        """Exact case-insensitive match on short ID, NAME, filename stem, module, or class."""
        tok = token.strip().lower()
        return tok in (
            self.ID,
            self.NAME.lower(),
            self.stem,
            self.module_name.lower(),
            self.class_name.lower(),
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.ID,
            "name": self.NAME,
            "version": self.VERSION,
            "description": self.DESCRIPTION,
            "platforms": list(self.PLATFORMS),
            "category": self.CATEGORY,
            "tags": list(self.TAGS),
            "cost": self.COST,
            "module": self.module_name,
        }


class PluginEngine:
    """
    Manages discovery and execution of XtractR plugins.
    
    Plugins run in child processes with CPU/memory limits. This is resource
    containment, not a filesystem/network sandbox. Strict mode refuses to run
    until a backend with those restrictions is configured.
    """
    
    def __init__(self, plugin_dir: str, db: Optional[CaseDatabase] = None,
                 isolation_mode: Optional[str] = None):
        self.plugin_dir = plugin_dir
        self.db = db
        self.isolation_mode = (isolation_mode or os.environ.get(
            "XTRACTR_PLUGIN_ISOLATION", "resource")).strip().lower()
        if self.isolation_mode not in {"resource", "strict"}:
            raise ValueError("XTRACTR_PLUGIN_ISOLATION must be 'resource' or 'strict'")
        if self.isolation_mode == "resource":
            logger.warning("Plugin execution has process/resource limits only; filesystem and network access are not sandboxed")
        self.plugins: List[PluginInfo] = []
        self._plugin_hashes: Dict[str, str] = {}
        self._discover_plugins()

    def _hash_plugin_source(self, filepath: str) -> str:
        """Compute SHA-256 of a plugin source file for provenance."""
        h = hashlib.sha256()
        with open(filepath, "rb") as f:
            while True:
                chunk = f.read(65536)
                if not chunk:
                    break
                h.update(chunk)
        return h.hexdigest()

    def _discover_plugins(self):
        """
        Scan plugin_dir for BasePlugin implementations using static AST parsing.
        INV-002: Sorted discovery for deterministic execution order.
        """
        logger.info(f"Scanning for plugins in {self.plugin_dir} (Static AST Mode)...")
        
        # INV-002: Sort filenames for deterministic plugin loading order
        filenames = sorted(os.listdir(self.plugin_dir))
        
        for filename in filenames:
            if filename.endswith(".py") and not filename.startswith("__"):
                module_name = f"plugins.{filename[:-3]}"
                filepath = os.path.join(self.plugin_dir, filename)
                try:
                    info = _static_discover_plugin(filepath)
                    if info:
                        plugin_info = PluginInfo(
                            name=info["NAME"],
                            version=info["VERSION"],
                            class_name=info["class_name"],
                            module_name=module_name,
                            filepath=os.path.abspath(filepath),
                            plugin_id=info["ID"],
                            description=info["DESCRIPTION"],
                            platforms=info["PLATFORMS"],
                            category=info["CATEGORY"],
                            tags=info["TAGS"],
                            cost=info["COST"],
                        )
                        logger.info(
                            f"Statically loaded plugin: [{plugin_info.ID}] {plugin_info.NAME} "
                            f"({plugin_info.VERSION}) platforms={plugin_info.PLATFORMS} category={plugin_info.CATEGORY}"
                        )
                        self.plugins.append(plugin_info)
                        self._plugin_hashes[plugin_info.NAME] = self._hash_plugin_source(filepath)
                except Exception as e:
                    logger.error(f"Failed to statically load plugin {filename}: {e}")
                    if self.db is not None:
                        self.db.log_event("PLUGIN_LOAD_FAIL", f"{filename}: {e}")
        
        # INV-002: Sort plugins by NAME for deterministic execution order
        self.plugins.sort(key=lambda p: p.NAME)

    def _suggest_tokens(self, bad_token: str) -> List[str]:
        candidates = sorted({p.ID for p in self.plugins})
        return difflib.get_close_matches(bad_token.lower(), candidates, n=3, cutoff=0.45)

    def recommend_plugins(self, vfs: BaseVFS) -> List[str]:
        """
        Safely inspect VFS filenames/extensions (zero plugin execution) to
        recommend the minimal set of relevant plugin IDs for this evidence.
        """
        recommended: Set[str] = set()
        for _, _, files in vfs.walk(""):
            for fname in files:
                low = fname.lower()
                if low in _AUTO_FILENAME_MAP:
                    recommended.update(_AUTO_FILENAME_MAP[low])
                if low.endswith((".json", ".jsonl")) and any(
                    k in low for k in ("m365", "gcp", "audit", "cloud", "entra")
                ):
                    recommended.add("linux-cloud")
                for exts, pids in _AUTO_EXT_MAP:
                    if low.endswith(exts):
                        recommended.update(pids)
        return sorted(recommended)

    def resolve_plugins(
        self,
        platforms: Optional[Iterable[str]] = None,
        categories: Optional[Iterable[str]] = None,
        tags: Optional[Iterable[str]] = None,
        include: Optional[Iterable[str]] = None,
        exclude: Optional[Iterable[str]] = None,
        exclude_categories: Optional[Iterable[str]] = None,
        profile: Optional[str] = None,
        profile_data: Optional[Dict[str, Any]] = None,
        fast_only: bool = False,
        auto_ids: Optional[Iterable[str]] = None,
        strict: bool = True,
    ) -> List[PluginInfo]:
        """
        Resolve the exact deterministic subset of plugins to execute.
        - Profile settings act as the base selector; explicit CLI flags refine/override.
        - `include` explicitly picks individual plugins (works standalone or with other filters).
        - Raises ValueError with close-match suggestions on unknown IDs/profiles when `strict=True`.
        """
        base_cfg: Dict[str, Any] = {}
        if profile:
            prof_key = profile.strip().lower()
            if prof_key not in PLUGIN_PROFILES:
                close = difflib.get_close_matches(prof_key, sorted(PLUGIN_PROFILES.keys()), n=3, cutoff=0.4)
                hint = f" Did you mean: {', '.join(close)}?" if close else ""
                raise ValueError(f"Unknown profile '{profile}'.{hint} Available: {', '.join(sorted(PLUGIN_PROFILES.keys()))}")
            base_cfg = dict(PLUGIN_PROFILES[prof_key])
        if profile_data:
            base_cfg.update(profile_data)

        plat_list = _normalize_tokens(platforms) or _normalize_tokens(base_cfg.get("platforms"))
        cat_list = _normalize_tokens(categories) or _normalize_tokens(base_cfg.get("categories"))
        tag_list = _normalize_tokens(tags) or _normalize_tokens(base_cfg.get("tags"))
        inc_list = _normalize_tokens(include)
        base_inc = _normalize_tokens(base_cfg.get("include"))
        exc_list = _normalize_tokens(exclude) + _normalize_tokens(base_cfg.get("exclude"))
        exc_cat_list = _normalize_tokens(exclude_categories) + _normalize_tokens(base_cfg.get("exclude_categories"))
        eff_fast = bool(fast_only or base_cfg.get("fast_only", False))
        auto_list = _normalize_tokens(auto_ids)

        # Validate explicit include/exclude tokens so typos never fail silently
        resolved_includes: Optional[Set[str]] = None
        if inc_list:
            resolved_includes = set()
            for tok in inc_list:
                matches = [p for p in self.plugins if p.matches_token(tok)]
                if not matches:
                    sugg = self._suggest_tokens(tok)
                    msg = f"Unknown plugin '{tok}'."
                    if sugg:
                        msg += f" Did you mean: {', '.join(sugg)}?"
                    if strict:
                        raise ValueError(msg)
                    logger.warning(msg)
                    continue
                for m in matches:
                    resolved_includes.add(m.NAME)
        elif base_inc:
            resolved_includes = {p.NAME for p in self.plugins if any(p.matches_token(t) for t in base_inc)}

        resolved_excludes: Set[str] = set()
        for tok in exc_list:
            matches = [p for p in self.plugins if p.matches_token(tok)]
            if not matches and strict:
                sugg = self._suggest_tokens(tok)
                hint = f" Did you mean: {', '.join(sugg)}?" if sugg else ""
                raise ValueError(f"Unknown excluded plugin '{tok}'.{hint}")
            for m in matches:
                resolved_excludes.add(m.NAME)

        selected: List[PluginInfo] = []
        for p in self.plugins:
            if resolved_includes is not None and p.NAME not in resolved_includes:
                continue
            if auto_ids is not None and not any(p.matches_token(aid) for aid in auto_list):
                continue
            if plat_list and not any(pl in p.PLATFORMS for pl in plat_list):
                continue
            if cat_list and p.CATEGORY not in cat_list:
                continue
            if tag_list and not any(t in p.TAGS for t in tag_list):
                continue
            if eff_fast and p.COST != "fast":
                continue
            if p.CATEGORY in exc_cat_list:
                continue
            if p.NAME in resolved_excludes:
                continue
            selected.append(p)

        # INV-002: Always deterministic sorted order
        selected.sort(key=lambda p: p.NAME)
        return selected

    def list_plugins(
        self,
        platforms: Optional[Iterable[str]] = None,
        categories: Optional[Iterable[str]] = None,
        tags: Optional[Iterable[str]] = None,
        fast_only: bool = False,
    ) -> List[Dict[str, Any]]:
        """Return structured metadata for discovered plugins (optionally filtered)."""
        items = self.resolve_plugins(
            platforms=platforms,
            categories=categories,
            tags=tags,
            fast_only=fast_only,
        )
        out = []
        for p in items:
            d = p.to_dict()
            d["source_sha256_prefix"] = self._plugin_hashes.get(p.NAME, "UNKNOWN")[:12]
            out.append(d)
        return out

    def get_available_taxonomy(self) -> Dict[str, List[str]]:
        """Return sorted lists of all discovered platforms, categories, and tags."""
        platforms: Set[str] = set()
        categories: Set[str] = set()
        tags: Set[str] = set()
        for p in self.plugins:
            platforms.update(p.PLATFORMS)
            categories.add(p.CATEGORY)
            tags.update(p.TAGS)
        return {
            "platforms": sorted(platforms),
            "categories": sorted(categories),
            "tags": sorted(tags),
            "profiles": sorted(PLUGIN_PROFILES.keys()),
        }

    def run_all(self, vfs: BaseVFS, context: Optional[Dict] = None) -> List[Artifact]:
        """
        Execute all capable plugins in isolated child processes.
        Kept for 100% backward compatibility.
        """
        return self.run_filtered(vfs=vfs, context=context)

    def run_filtered(
        self,
        vfs: BaseVFS,
        context: Optional[Dict] = None,
        platforms: Optional[Iterable[str]] = None,
        categories: Optional[Iterable[str]] = None,
        tags: Optional[Iterable[str]] = None,
        include: Optional[Iterable[str]] = None,
        exclude: Optional[Iterable[str]] = None,
        exclude_categories: Optional[Iterable[str]] = None,
        profile: Optional[str] = None,
        profile_data: Optional[Dict[str, Any]] = None,
        fast_only: bool = False,
        auto_detect: bool = False,
        dry_run: bool = False,
        strict: bool = True,
    ) -> List[Artifact]:
        """
        Execute only the selected subset of plugins in isolated child processes.
        Records exact filter metadata in the Merkle-chained custody ledger so
        partial/targeted runs are fully transparent and court-defensible.
        """
        context = context or {}
        auto_ids: Optional[List[str]] = None
        if auto_detect:
            auto_ids = self.recommend_plugins(vfs)
            logger.info(f"Auto-detect recommended plugins: {auto_ids}")

        selected_plugins = self.resolve_plugins(
            platforms=platforms,
            categories=categories,
            tags=tags,
            include=include,
            exclude=exclude,
            exclude_categories=exclude_categories,
            profile=profile,
            profile_data=profile_data,
            fast_only=fast_only,
            auto_ids=auto_ids,
            strict=strict,
        )

        if dry_run:
            logger.info(f"[DRY-RUN] Would execute {len(selected_plugins)} plugin(s): {[p.ID for p in selected_plugins]}")
            return []

        is_filtered = any([
            platforms, categories, tags, include, exclude, exclude_categories,
            (profile and profile.lower() != "all"), profile_data, fast_only, auto_detect,
        ])
        if self.db is None:
            raise RuntimeError("CaseDatabase is required to execute plugins (use dry_run=True or list_plugins() without a DB)")

        if self.isolation_mode == "strict":
            message = ("Strict plugin isolation is unavailable: this build has no enforced filesystem/network sandbox. "
                       "Refusing to execute parsers against untrusted evidence.")
            self.db.log_event("PLUGIN_ISOLATION_REFUSED", message, actor="SYSTEM")
            raise RuntimeError(message)

        if is_filtered:
            filter_summary = {
                "profile": profile,
                "platforms": _normalize_tokens(platforms),
                "categories": _normalize_tokens(categories),
                "tags": _normalize_tokens(tags),
                "include": _normalize_tokens(include),
                "exclude": _normalize_tokens(exclude),
                "exclude_categories": _normalize_tokens(exclude_categories),
                "fast_only": bool(fast_only),
                "auto_detect": bool(auto_detect),
                "selected_ids": [p.ID for p in selected_plugins],
                "selected_count": len(selected_plugins),
            }
            self.db.log_event(
                "PLUGIN_RUN_FILTER",
                json.dumps(filter_summary, sort_keys=True),
                actor="SYSTEM",
            )

        all_artifacts = []
        source_path = vfs.source_path
        
        # Ensure single run-scoped execution_id exists
        session_execution_id = self.db.get_metadata("session_execution_id")
        if not session_execution_id:
            session_execution_id = str(uuid.uuid4())
            self.db.set_metadata("session_execution_id", session_execution_id)
        
        for plugin_info in selected_plugins:
            try:
                logger.info(f"Running Plugin: {plugin_info.NAME} [Process Isolated]...")
                start_time = TimeProvider.now_ms()
                artifacts = []
                
                original_hash = self._plugin_hashes.get(plugin_info.NAME, "UNKNOWN")
                
                # Execute in isolated child process
                try:
                    mp_context = multiprocessing.get_context("spawn")
                    result_queue = mp_context.Queue(maxsize=1)
                    process = mp_context.Process(
                        target=_plugin_process_entry,
                        args=(result_queue, plugin_info.module_name, plugin_info.class_name,
                              source_path, context, self.plugin_dir, original_hash,
                              plugin_info.filepath),
                    )
                    process.start()
                    try:
                        ok, payload = result_queue.get(timeout=MAX_WALL_SECONDS)
                        process.join(timeout=2)
                        if process.is_alive():
                            process.terminate()
                            process.join(timeout=2)
                        if process.is_alive() and hasattr(process, "kill"):
                            process.kill()
                            process.join()
                        if not ok:
                            raise RuntimeError(payload)
                        result = payload
                    except QueueEmpty as timeout_error:
                        if process.is_alive():
                            process.terminate()
                            process.join(timeout=2)
                        if process.is_alive() and hasattr(process, "kill"):
                            process.kill()
                            process.join()
                        raise FuturesTimeoutError() from timeout_error
                    finally:
                        result_queue.close()
                    
                    status = result["status"]
                    error_msg = result.get("error_msg", "")
                    
                    if status == "SKIPPED":
                        logger.info(f"Plugin {plugin_info.NAME} was skipped (can_parse returned False).")
                        continue
                    
                    if status == "TAMPERED":
                        logger.critical(f"PLUGIN_SOURCE_TAMPERED: {plugin_info.NAME} source hash changed!")
                        self.db.log_event(
                            "PLUGIN_SOURCE_TAMPERED",
                            f"{plugin_info.NAME}: expected={original_hash[:16]}...",
                            actor="SYSTEM"
                        )
                        # Write failure to plugin_runs
                        end_time = TimeProvider.now_ms()
                        cursor = self.db._conn.cursor()
                        cursor.execute("""
                            INSERT INTO plugin_runs 
                            (execution_id, plugin_name, plugin_source_hash, start_time, end_time, 
                             status, artifacts_count, error_msg)
                            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                        """, (session_execution_id, plugin_info.NAME, original_hash, start_time, end_time, "TAMPERED", 0, error_msg))
                        self.db._conn.commit()
                        continue
                    
                    if status in ("SUCCESS", "PARTIAL", "RESOURCE_LIMIT"):
                        # Deserialize and validate artifacts
                        raw_artifacts = _deserialize_artifacts(result["artifacts"])
                        valid_artifacts, invalid_artifacts = validate_artifact_batch(raw_artifacts)
                        
                        if invalid_artifacts:
                            for inv_art, reason in invalid_artifacts:
                                self.db.log_event(
                                    "ARTIFACT_VALIDATION_FAIL",
                                    f"Plugin={plugin_info.NAME} ArtifactID={inv_art.artifact_id}: {reason}",
                                    actor="SYSTEM"
                                )
                            logger.warning(
                                f"Plugin {plugin_info.NAME}: {len(invalid_artifacts)} artifacts rejected, "
                                f"{len(valid_artifacts)} accepted"
                            )
                        
                        artifacts = valid_artifacts
                        all_artifacts.extend(artifacts)
                        
                        # Refine status
                        if status == "RESOURCE_LIMIT":
                            error_msg = f"RESOURCE_LIMIT: {error_msg}; {len(artifacts)} artifacts saved before limit"
                        elif invalid_artifacts:
                            status = "PARTIAL"
                            error_msg = f"{len(invalid_artifacts)} artifacts rejected"
                        
                        logger.info(
                            f"Plugin {plugin_info.NAME} finished. "
                            f"{len(artifacts)} valid artifacts. "
                            f"Output: {result.get('cumulative_bytes', 0)} bytes."
                        )
                        
                        # Handle partial failures reported by plugin
                        plugin_errors = result.get("errors", [])
                        if plugin_errors:
                            for err in plugin_errors:
                                logger.error(f"Plugin {plugin_info.NAME} partial failure: {err}")
                                self.db.log_event(
                                    "PLUGIN_PARTIAL_FAILURE",
                                    f"Plugin={plugin_info.NAME}: {err}",
                                    actor="SYSTEM"
                                )
                    
                    if status == "RESOURCE_LIMIT":
                        self.db.log_event("PLUGIN_RESOURCE_LIMIT", f"{plugin_info.NAME}: {error_msg}")
                
                except FuturesTimeoutError:
                    status = "TIMEOUT"
                    error_msg = f"Wall-clock timeout ({MAX_WALL_SECONDS}s)"
                    logger.error(f"Plugin {plugin_info.NAME} timed out")
                    self.db.log_event("PLUGIN_TIMEOUT", f"{plugin_info.NAME}: {error_msg}")
                
                except Exception as e:
                    status = "ERROR"
                    error_msg = str(e)
                    logger.error(f"Plugin {plugin_info.NAME} failed: {e}")
                    self.db.log_event("PLUGIN_ERROR", f"{plugin_info.NAME}: {error_msg}")
                
                # Store valid artifacts in database
                if status in ("SUCCESS", "PARTIAL", "RESOURCE_LIMIT") and artifacts:
                    cursor = self.db._conn.cursor()
                    for art in artifacts:
                        details_json = json.dumps(art.details, sort_keys=True, default=str)
                        cursor.execute("""
                            INSERT INTO derived_artifacts 
                            (execution_id, artifact_type, source_path, sha256, plugin_name, 
                             plugin_version, timestamp_utc, details, actor)
                            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """, (
                            session_execution_id,
                            art.artifact_type, 
                            art.source_path, 
                            art.reference_hash, 
                            plugin_info.NAME, 
                            plugin_info.VERSION, 
                            art.timestamp_utc,
                            details_json,
                            art.actor
                        ))
                    self.db._conn.commit()

                end_time = TimeProvider.now_ms()
                
                # Log plugin run with provenance
                cursor = self.db._conn.cursor()
                cursor.execute("""
                    INSERT INTO plugin_runs 
                    (execution_id, plugin_name, plugin_source_hash, start_time, end_time, 
                     status, artifacts_count, error_msg)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    session_execution_id, plugin_info.NAME, original_hash, 
                    start_time, end_time, status,
                    len(artifacts) if status in ("SUCCESS", "PARTIAL", "RESOURCE_LIMIT") else 0, 
                    error_msg
                ))
                self.db._conn.commit()

            except Exception as e:
                logger.critical(f"Engine Error running {plugin_info.NAME}: {e}")
                self.db.log_event("ENGINE_ERROR", f"{plugin_info.NAME}: {e}")
        
        return all_artifacts
