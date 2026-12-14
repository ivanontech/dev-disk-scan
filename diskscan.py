#!/usr/bin/env python3
"""Dev Disk Scan (Graveworks): a READ-ONLY report of regenerable developer junk.

Finds node_modules, build caches, virtualenvs, package-manager caches, Xcode
DerivedData, Hugging Face models and more, then prints the size on disk, age
and a risk label for each category:

  SAFE-REGENERABLE  rebuilt or re-downloaded by your tools
  REVIEW            probably regenerable, but look first
  REPORT-ONLY       large, but needs its own tool (Docker, Ollama, Xcode Organizer)

It never deletes, moves, renames, chmods or writes anything. There is no
delete mode in this tool. Python 3.9+ standard library only.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import time

VERSION = "0.1.0"
TOOL = "dev-disk-scan"

SAFE = "SAFE-REGENERABLE"
REVIEW = "REVIEW"
REPORT = "REPORT-ONLY"
RISK_ORDER = {SAFE: 0, REVIEW: 1, REPORT: 2}

GB = 1e9
MB = 1e6

DEFAULTS = {
    "roots": ["~"],
    "min_mb": 10,
    "min_age_hours": 1,
    "max_depth": 12,
    "time_limit_s": 900,
    "log_min_mb": 100,
    "extra_deny": [],
    "check_docker": True,
    "check_time_machine": True,
    "check_git_worktrees": True,
    "docker": "docker",
    "tmutil": "/usr/bin/tmutil",
    "git": "git",
}

# --------------------------------------------------------------------------
# Hard denylist: never scanned, never listed
# --------------------------------------------------------------------------
SYSTEM_DENY = [
    "/System", "/Library", "/Applications", "/usr", "/bin", "/sbin", "/etc",
    "/private/etc", "/private/var/db", "/private/var/root", "/private/var/vm",
    "/opt", "/cores", "/dev", "/Network", "/nix",
]
HOME_DENY = [
    "Documents", "Desktop", "Pictures", "Movies", "Music",
    ".ssh", ".gnupg",
    "Library/Mobile Documents", "Library/CloudStorage", "Library/Keychains",
    "Library/Mail", "Library/Messages", "Library/Containers",
    "Library/Group Containers", "Library/Application Support/MobileSync",
]
PROTECTED_COMPONENTS = {".git", ".ssh", ".gnupg", "Keychains"}
PROTECTED_FILES = {".env", ".netrc", "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"}
ENV_TEMPLATE_SUFFIXES = (".example", ".sample", ".template", ".dist", ".defaults")

# Home-relative paths the generic walk never descends into. ~/Library is only
# reached through the KNOWN table below; the rest are handled as known caches.
PRUNE_RELS = ["Library", ".Trash", ".npm", ".cache", ".gradle", ".m2", ".ollama",
              ".yarn", ".pnpm-store", ".local/share/pnpm", ".rustup", ".cargo"]

HF_NOTE = "re-downloads on next use; gated/private models need your token again"

# (category, home-relative path, mode, risk, note)
# mode "self": the directory itself is one item; "children": each subdirectory is one item.
KNOWN = [
    ("xcode-derived-data", "Library/Developer/Xcode/DerivedData", "children", SAFE,
     "Xcode rebuilds it; the next build of that project is slower"),
    ("xcode-archives", "Library/Developer/Xcode/Archives", "self", REPORT,
     "holds dSYMs for builds you shipped; prune in Xcode Organizer"),
    ("ios-device-support", "Library/Developer/Xcode/iOS DeviceSupport", "children", SAFE,
     "re-copied from the device the next time it connects (slow)"),
    ("ios-device-support", "Library/Developer/Xcode/watchOS DeviceSupport", "children", SAFE,
     "re-copied from the device the next time it connects (slow)"),
    ("ios-device-support", "Library/Developer/Xcode/tvOS DeviceSupport", "children", SAFE,
     "re-copied from the device the next time it connects (slow)"),
    ("coresimulator-caches", "Library/Developer/CoreSimulator/Caches", "self", SAFE,
     "simulator dyld/runtime caches, rebuilt on demand"),
    ("coresimulator-devices", "Library/Developer/CoreSimulator/Devices", "self", REPORT,
     "simulator data; use `xcrun simctl delete unavailable` instead"),
    ("huggingface-cache", ".cache/huggingface/hub", "children", REVIEW, HF_NOTE),
    ("ollama-models", ".ollama/models", "self", REPORT, "use `ollama rm <model>`"),
    ("pip-cache", "Library/Caches/pip", "self", SAFE, "pip download cache"),
    ("pip-cache", ".cache/pip", "self", SAFE, "pip download cache"),
    ("npm-cache", ".npm/_cacache", "self", SAFE, "npm download cache"),
    ("yarn-cache", "Library/Caches/Yarn", "self", SAFE, "yarn download cache"),
    ("yarn-cache", ".cache/yarn", "self", SAFE, "yarn download cache"),
    ("yarn-cache", ".yarn/berry/cache", "self", SAFE, "yarn berry global cache"),
    ("pnpm-store", "Library/pnpm/store", "self", REVIEW,
     "node_modules hard-link into it; prefer `pnpm store prune`"),
    ("pnpm-store", ".local/share/pnpm/store", "self", REVIEW,
     "node_modules hard-link into it; prefer `pnpm store prune`"),
    ("pnpm-store", ".pnpm-store", "self", REVIEW,
     "node_modules hard-link into it; prefer `pnpm store prune`"),
    ("homebrew-cache", "Library/Caches/Homebrew", "self", SAFE, "same as `brew cleanup -s`"),
    ("homebrew-cache", ".cache/Homebrew", "self", SAFE, "same as `brew cleanup -s`"),
    ("gradle-cache", ".gradle/caches", "self", SAFE,
     "re-downloaded on next build; offline builds need network once"),
    ("gradle-cache", ".gradle/wrapper/dists", "self", SAFE, "Gradle distributions, re-downloaded"),
    ("maven-repo", ".m2/repository", "self", REVIEW,
     "may hold artifacts you `mvn install`ed locally that exist nowhere else"),
    ("go-build-cache", "Library/Caches/go-build", "self", SAFE, "same as `go clean -cache`"),
    ("go-build-cache", ".cache/go-build", "self", SAFE, "same as `go clean -cache`"),
    ("cocoapods-cache", "Library/Caches/CocoaPods", "self", SAFE, "CocoaPods download cache"),
]

JS_CACHE_DIRS = {".next", ".nuxt", ".turbo", ".parcel-cache"}
PY_CACHE_DIRS = {"__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache"}
JS_LOCKFILES = {"package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml",
                "bun.lockb", "bun.lock"}
PY_MANIFESTS = {"requirements.txt", "requirements-dev.txt", "requirements.in", "pyproject.toml",
                "Pipfile", "Pipfile.lock", "setup.py", "setup.cfg", "poetry.lock", "uv.lock"}


class ScanError(Exception):
    pass


# --------------------------------------------------------------------------
# small helpers
# --------------------------------------------------------------------------
def _cf(p: str) -> str:
    # APFS/HFS+ are case-insensitive by default: compare case-folded on macOS.
    return p.casefold() if sys.platform == "darwin" else p


def norm(p: str) -> str:
    return os.path.normpath(os.path.abspath(os.path.expanduser(p)))


def under(p: str, d: str) -> bool:
    """True if p == d or p is inside d (lexical, after normalisation)."""
    a, b = _cf(os.path.normpath(p)), _cf(os.path.normpath(d))
    if b == "/":
        return True
    return a == b or a.startswith(b + "/")


def same(a: str, b: str) -> bool:
    return _cf(os.path.normpath(a)) == _cf(os.path.normpath(b))


def now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def gb(n: float) -> str:
    return f"{n / GB:.2f}"


def human(n: float) -> str:
    if abs(n) >= GB:
        return f"{n / GB:.2f} GB"
    if abs(n) >= MB:
        return f"{n / MB:.1f} MB"
    return f"{n / 1e3:.0f} KB"


def short(p: str, home: str) -> str:
    if p and under(p, home):
        return "~" + p[len(home):] if not same(p, home) else "~"
    return p


def is_protected_name(name: str) -> bool:
    if name in PROTECTED_COMPONENTS or name in PROTECTED_FILES:
        return True
    if name.startswith(".env.") and not name.endswith(ENV_TEMPLATE_SUFFIXES):
        return True
    if name.endswith(".keychain") or name.endswith(".keychain-db"):
        return True
    return False


def clean_env() -> dict:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env["LC_ALL"] = "C"
    return env


def run(args, timeout=60, cwd=None):
    return subprocess.run(args, capture_output=True, timeout=timeout, cwd=cwd, env=clean_env())


def which(exe: str):
    if os.path.isabs(exe):
        return exe if os.access(exe, os.X_OK) else None
    return shutil.which(exe)


def load_config(path=None) -> dict:
    """Defaults, optionally overridden by a JSON file (read-only)."""
    cfg = json.loads(json.dumps(DEFAULTS))
    if path:
        with open(os.path.expanduser(path)) as f:
            user = json.load(f)
        for k, v in user.items():
            if not k.startswith("_") and k in DEFAULTS:
                cfg[k] = v
    return cfg


def expand_home(p: str, home: str) -> str:
    if p == "~" or p.startswith("~/"):
        p = home + p[1:]
    return norm(p)


def homes(home: str):
    # Include both the lexical and symlink-resolved forms of each home, so
    # protected folders are still matched when roots were realpath()'d
    # (e.g. /var -> /private/var on macOS).
    out = []
    for h in (home, os.path.expanduser("~")):
        for cand in (norm(h), os.path.realpath(norm(h))):
            if not any(same(cand, o) for o in out):
                out.append(cand)
    return out


# --------------------------------------------------------------------------
# Denylist
# --------------------------------------------------------------------------
def static_deny(p: str, home: str, extra_deny=()):
    """Reasons that hold no matter which roots were passed."""
    if p == "/":
        return "filesystem root"
    for d in SYSTEM_DENY:
        if under(p, d):
            return f"system path {d}"
    for h in homes(home):
        for rel in HOME_DENY:
            if under(p, os.path.join(h, rel)):
                return f"protected folder ~/{rel}"
        lib = os.path.join(h, "Library")
        if under(p, lib) and not same(p, lib):
            if not any(under(p, os.path.join(h, k[1])) for k in KNOWN):
                return "inside ~/Library but not a known cache location"
    for comp in p.split("/"):
        if comp in PROTECTED_COMPONENTS:
            return f"protected path component {comp}"
    if is_protected_name(os.path.basename(p)):
        return f"protected name {os.path.basename(p)}"
    for d in extra_deny or ():
        if under(p, norm(d)):
            return f"excluded {d}"
    return None


def deny_reason(p: str, roots, home: str, extra_deny=()):
    """None if p may be listed; else a human-readable reason."""
    p = norm(p)
    r = static_deny(p, home, extra_deny)
    if r:
        return r
    for h in homes(home):
        if same(p, h):
            return "home directory itself"
    if any(same(p, root) for root in roots):
        return "path is a scan root"
    if not any(under(p, root) for root in roots):
        return "outside the given roots"
    if under(p, "/Volumes") and not any(under(root, "/Volumes") and under(p, root) for root in roots):
        return "external volume not passed as a root"
    return None


def validate_roots(roots, home, extra_deny=()):
    out = []
    for r in roots:
        rp = os.path.realpath(expand_home(r, home) if r.startswith("~") else r)
        if not os.path.isdir(rp):
            raise ScanError(f"root does not exist or is not a directory: {r}")
        reason = static_deny(rp, home, extra_deny)
        if reason:
            raise ScanError(f"refusing root {r}: {reason}")
        out.append(rp)
    # drop roots nested inside other roots
    out = sorted(set(out), key=len)
    final = []
    for r in out:
        if not any(under(r, f) for f in final):
            final.append(r)
    return final


# --------------------------------------------------------------------------
# Classification
# --------------------------------------------------------------------------
def known_entries(home: str):
    ents = list(KNOWN)
    for var, sub in (("HF_HUB_CACHE", ""), ("HUGGINGFACE_HUB_CACHE", ""), ("HF_HOME", "hub")):
        v = os.environ.get(var)
        if v:
            p = norm(os.path.join(v, sub)) if sub else norm(v)
            if under(p, home):
                rel = os.path.relpath(p, home)
                if not any(e[1] == rel for e in ents):
                    ents.append(("huggingface-cache", rel, "children", REVIEW, HF_NOTE))
    return ents


def _listdir(p):
    try:
        return set(os.listdir(p))
    except OSError:
        return set()


def find_ancestor_lockfile(parent: str, depth=4):
    cur = parent
    for _ in range(depth):
        nxt = os.path.dirname(cur)
        if nxt == cur:
            return None
        cur = nxt
        names = _listdir(cur)
        if names & JS_LOCKFILES:
            return cur
        if ".git" in names:
            return None
    return None


def classify_dir(path: str, names: set, parent_names: set):
    """Generic project-level categories. Returns (category, risk, note) or None."""
    name = os.path.basename(path)
    parent = os.path.dirname(path)
    if "pyvenv.cfg" in names:
        found = sorted(parent_names & PY_MANIFESTS) or sorted(
            n for n in parent_names if n.startswith("requirements") and n.endswith(".txt"))
        if found:
            return ("python-venv", SAFE, f"recreate from {found[0]} next to it")
        return ("python-venv", REVIEW, "no requirements/pyproject next to it: may not be reproducible")
    if name == "node_modules":
        if "package.json" not in parent_names:
            return ("node_modules", REVIEW, "no package.json next to it")
        if parent_names & JS_LOCKFILES:
            return ("node_modules", SAFE, "reinstall with your package manager")
        if find_ancestor_lockfile(parent):
            return ("node_modules", SAFE, "workspace package; lockfile in a parent folder")
        return ("node_modules", REVIEW, "no lockfile: a reinstall may resolve different versions")
    if name in JS_CACHE_DIRS:
        if "package.json" in parent_names:
            return ("js-build-cache", SAFE, "rebuilt by the next dev/build run")
        return ("js-build-cache", REVIEW, "no package.json next to it")
    if name in PY_CACHE_DIRS:
        return ("python-cache", SAFE, "recreated automatically")
    if name == "target" and "Cargo.toml" in parent_names and (
            "CACHEDIR.TAG" in names or "debug" in names or "release" in names):
        return ("rust-target", SAFE, "rebuilt by cargo build")
    return None


def classify(path: str, home: str):
    """Category/risk of a single path inside a known cache location."""
    path = norm(path)
    for cat, rel, mode, risk, note in known_entries(home):
        kp = os.path.join(norm(home), rel)
        if mode == "self" and same(path, kp):
            return (cat, risk, note)
        if mode == "children" and same(os.path.dirname(path), kp):
            if cat == "ios-device-support" and is_newest_child(path):
                return (cat, REVIEW, "newest device-support version: likely your current device")
            return (cat, risk, note)
    if not os.path.isdir(path) or os.path.islink(path):
        return None
    return classify_dir(path, _listdir(path), _listdir(os.path.dirname(path)))


def is_newest_child(path: str) -> bool:
    """True if no sibling directory is newer (ties count as newest: fail safe)."""
    parent = os.path.dirname(path)
    try:
        mine = os.lstat(path).st_mtime
    except OSError:
        return True
    for n in _listdir(parent):
        p = os.path.join(parent, n)
        try:
            st = os.lstat(p)
        except OSError:
            continue
        if stat.S_ISDIR(st.st_mode) and not same(p, path) and st.st_mtime > mine:
            return False
    return True


# --------------------------------------------------------------------------
# Inventory (sizes)
# --------------------------------------------------------------------------
def inventory(path: str) -> dict:
    """Logical and allocated bytes of regular files under path. Never follows symlinks."""
    st0 = os.lstat(path)
    logical = allocated = files = errors = 0
    latest = st0.st_mtime
    protected = []
    seen = set()
    stack = [path]
    while stack:
        d = stack.pop()
        try:
            it = os.scandir(d)
        except OSError:
            errors += 1
            continue
        with it:
            for e in it:
                try:
                    st = e.stat(follow_symlinks=False)
                except OSError:
                    errors += 1
                    continue
                if st.st_mtime > latest:
                    latest = st.st_mtime
                if is_protected_name(e.name) and len(protected) < 5:
                    protected.append(os.path.relpath(e.path, path))
                if stat.S_ISDIR(st.st_mode):
                    stack.append(e.path)
                elif stat.S_ISREG(st.st_mode):
                    files += 1
                    if st.st_nlink > 1:
                        key = (st.st_dev, st.st_ino)
                        if key in seen:
                            continue
                        seen.add(key)
                    logical += st.st_size
                    allocated += getattr(st, "st_blocks", 0) * 512
    return {"logical_bytes": logical, "allocated_bytes": allocated, "files": files,
            "latest_mtime": latest, "protected_inside": protected, "read_errors": errors}


# --------------------------------------------------------------------------
# git (read-only queries: status, ls-files, worktree list)
# --------------------------------------------------------------------------
def _porcelain_path(line: str) -> str:
    p = line[3:]
    if " -> " in p:
        p = p.split(" -> ", 1)[1]
    if p.startswith('"') and p.endswith('"'):
        p = p[1:-1]
    return p.rstrip("/")


def git_dirty(cfg, repo: str, ignore_path: str = None):
    """Returns (dirty: bool|None, detail). None means the check could not run.

    Changes inside ignore_path (the folder being reported) don't count: an
    un-ignored node_modules shows up as untracked otherwise.
    """
    exe = which(cfg.get("git", "git"))
    if not exe:
        return None, "git not found"
    try:
        r = run([exe, "--no-optional-locks", "-C", repo, "status", "--porcelain"], timeout=120)
    except (OSError, subprocess.TimeoutExpired) as e:
        return None, f"git status failed: {e.__class__.__name__}"
    if r.returncode != 0:
        return None, "git status failed: " + r.stderr.decode(errors="replace").strip()[:200]
    lines = [l for l in r.stdout.decode(errors="replace").splitlines() if l.strip()]
    if ignore_path:
        rel = os.path.relpath(ignore_path, repo).rstrip("/")
        lines = [l for l in lines if not (_porcelain_path(l) == rel or _porcelain_path(l).startswith(rel + "/"))]
    return (len(lines) > 0), f"{len(lines)} uncommitted change(s)"


def git_tracked_count(cfg, repo: str, path: str):
    exe = which(cfg.get("git", "git"))
    if not exe:
        return None
    rel = os.path.relpath(path, repo)
    try:
        r = run([exe, "--no-optional-locks", "-C", repo, "ls-files", "-z", "--", rel], timeout=120)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if r.returncode != 0:
        return None
    return len([x for x in r.stdout.split(b"\0") if x])


# --------------------------------------------------------------------------
# Scan
# --------------------------------------------------------------------------
def make_item(path, cat, risk, note, inv, repo=None):
    age = max(0.0, (time.time() - inv["latest_mtime"]) / 86400)
    return {
        "id": hashlib.sha1(path.encode()).hexdigest()[:10],
        "category": cat, "risk": risk, "path": path,
        "logical_bytes": inv["logical_bytes"], "allocated_bytes": inv["allocated_bytes"],
        "files": inv["files"], "latest_mtime": round(inv["latest_mtime"], 3),
        "age_days": round(age, 1), "note": note, "repo": repo,
        "protected_inside": inv["protected_inside"],
    }


def scan(cfg, roots=None, home=None, min_mb=None, progress=None):
    home = os.path.realpath(norm(home or "~"))
    extra = cfg.get("extra_deny") or []
    roots = validate_roots(roots or cfg["roots"], home, extra)
    min_bytes = float(cfg["min_mb"] if min_mb is None else min_mb) * MB
    deadline = time.time() + float(cfg.get("time_limit_s") or 1e9)
    max_depth = int(cfg.get("max_depth", 12))
    log_min = float(cfg.get("log_min_mb", 100)) * MB
    items, small, repos, errors = [], {}, [], 0
    partial = False
    seen_paths = set()

    def add(path, cls, repo=None):
        nonlocal errors
        cat, risk, note = cls
        if _cf(path) in seen_paths:
            return
        try:
            inv = inventory(path)
        except OSError:
            errors += 1
            return
        errors += inv["read_errors"]
        if inv["allocated_bytes"] < min_bytes and (risk != REPORT or inv["allocated_bytes"] == 0):
            s = small.setdefault(cat, {"count": 0, "allocated_bytes": 0})
            s["count"] += 1
            s["allocated_bytes"] += inv["allocated_bytes"]
            return
        seen_paths.add(_cf(path))
        if inv["protected_inside"] and risk == SAFE:
            risk = REVIEW
            note = "contains protected file(s) (" + ", ".join(inv["protected_inside"]) + "); look before removing"
        items.append(make_item(path, cat, risk, note, inv, repo))
        if progress:
            progress(len(items))

    # 1. known locations
    for cat, rel, mode, risk, note in known_entries(home):
        kp = os.path.join(home, rel)
        if not any(under(kp, r) for r in roots) or deny_reason(kp, roots, home, extra):
            continue
        if not os.path.isdir(kp) or os.path.islink(kp):
            continue
        if mode == "self":
            add(kp, (cat, risk, note))
        else:
            for n in sorted(_listdir(kp)):
                c = os.path.join(kp, n)
                if os.path.isdir(c) and not os.path.islink(c) and not deny_reason(c, roots, home, extra):
                    add(c, classify(c, home) or (cat, risk, note))

    # 2. ~/Library/Logs (oversized logs)
    logs = []
    ld = os.path.join(home, "Library", "Logs")
    if os.path.isdir(ld) and any(under(ld, r) for r in roots):
        for dp, dns, fns in os.walk(ld):
            if dp.count("/") - ld.count("/") >= 3:
                dns[:] = []
            for fn in fns:
                if fn.endswith(".log"):
                    fp = os.path.join(dp, fn)
                    try:
                        st = os.lstat(fp)
                    except OSError:
                        continue
                    if stat.S_ISREG(st.st_mode) and st.st_size >= log_min:
                        logs.append((fp, st))

    # 3. generic walk
    prune = [os.path.join(h, r) for h in homes(home) for r in PRUNE_RELS]
    for root in roots:
        try:
            root_dev = os.lstat(root).st_dev
        except OSError:
            continue
        stack = [(root, 0, set(), None)]
        while stack:
            if time.time() > deadline:
                partial = True
                break
            d, depth, parent_names, repo = stack.pop()
            try:
                entries = list(os.scandir(d))
            except OSError:
                errors += 1
                continue
            names = {e.name for e in entries}
            if not same(d, root):
                cls = classify_dir(d, names, parent_names)
                if cls:
                    add(d, cls, repo)
                    continue
            if ".git" in names:
                repo = d
                if os.path.isdir(os.path.join(d, ".git")) and not os.path.islink(os.path.join(d, ".git")):
                    repos.append(d)
            for e in entries:
                try:
                    if e.is_symlink():
                        continue
                    if e.is_dir(follow_symlinks=False):
                        c = e.path
                        if depth + 1 > max_depth:
                            continue
                        if any(same(c, p) for p in prune):
                            continue
                        if e.name in PROTECTED_COMPONENTS or deny_reason(c, roots, home, extra):
                            continue
                        if e.stat(follow_symlinks=False).st_dev != root_dev:
                            continue  # another volume / mount point
                        stack.append((c, depth + 1, names, repo))
                    elif e.name.endswith(".log") and e.is_file(follow_symlinks=False):
                        st = e.stat(follow_symlinks=False)
                        if st.st_size >= log_min:
                            logs.append((e.path, st))
                except OSError:
                    errors += 1
        if partial:
            break

    for fp, st in logs:
        r = deny_reason(fp, roots, home, extra)
        if _cf(fp) in seen_paths or (r and not r.startswith("inside ~/Library")):
            continue
        seen_paths.add(_cf(fp))
        inv = {"logical_bytes": st.st_size, "allocated_bytes": getattr(st, "st_blocks", 0) * 512,
               "files": 1, "latest_mtime": st.st_mtime, "protected_inside": []}
        items.append(make_item(fp, "oversized-logs", REVIEW,
                               "large log file; check what writes it before trimming", inv))

    # 4. per-item notes: recent activity and git state (read-only git queries)
    min_age = float(cfg.get("min_age_hours", 1)) * 3600
    for it in items:
        if it["risk"] != SAFE:
            continue
        notes = []
        if time.time() - it["latest_mtime"] < min_age:
            notes.append(f"modified in the last {cfg.get('min_age_hours', 1)}h: probably in use")
        repo = it.get("repo")
        if repo and (partial or time.time() > deadline):
            notes.append("git state not checked (scan time limit)")
        elif repo:
            dirty, _detail = git_dirty(cfg, repo, it["path"])
            tracked = git_tracked_count(cfg, repo, it["path"])
            if tracked:
                it["risk"] = REVIEW
                notes.append(f"{tracked} file(s) inside are tracked by git")
            elif dirty:
                notes.append("its git repo has uncommitted changes: commit before removing anything")
            elif dirty is None:
                notes.append("git status could not run")
        if notes:
            it["note"] = it["note"] + "; " + "; ".join(notes)

    report = {}
    if cfg.get("check_docker", True):
        report["docker"] = docker_report(cfg)
    if cfg.get("check_time_machine", True):
        report["time_machine"] = tm_report(cfg)
    if cfg.get("check_git_worktrees", True):
        report["stale_git_worktrees"] = worktree_report(cfg, repos[:300], deadline + 30)

    items.sort(key=lambda i: (-i["allocated_bytes"], i["path"]))
    usage = shutil.disk_usage(roots[0])
    return {
        "tool": TOOL, "version": VERSION, "kind": "scan", "created": now_iso(),
        "platform": sys.platform, "home": home, "roots": roots,
        "settings": {"min_mb": min_bytes / MB, "min_age_hours": cfg.get("min_age_hours", 1),
                     "max_depth": max_depth, "log_min_mb": log_min / MB},
        "partial": partial, "read_errors": errors,
        "free_bytes": usage.free, "total_bytes": usage.total,
        "items": items, "below_threshold": small,
        "categories": summarize(items), "totals": totals(items), "report": report,
    }


def summarize(items):
    groups = {}
    for it in items:
        k = (it["category"], it["risk"])
        g = groups.setdefault(k, {"category": k[0], "risk": k[1], "items": 0, "logical_bytes": 0,
                                  "allocated_bytes": 0, "newest_age_days": None, "oldest_age_days": None})
        g["items"] += 1
        g["logical_bytes"] += it["logical_bytes"]
        g["allocated_bytes"] += it["allocated_bytes"]
        a = it["age_days"]
        g["newest_age_days"] = a if g["newest_age_days"] is None else min(g["newest_age_days"], a)
        g["oldest_age_days"] = a if g["oldest_age_days"] is None else max(g["oldest_age_days"], a)
    return sorted(groups.values(), key=lambda g: (RISK_ORDER[g["risk"]], -g["allocated_bytes"]))


def totals(items):
    t = {SAFE: 0, REVIEW: 0, REPORT: 0}
    for it in items:
        t[it["risk"]] += it["allocated_bytes"]
    return t


def docker_report(cfg):
    exe = which(cfg.get("docker", "docker"))
    if not exe:
        return {"available": False}
    try:
        r = run([exe, "system", "df"], timeout=20)
    except (OSError, subprocess.TimeoutExpired) as e:
        return {"available": True, "error": f"docker system df failed: {e.__class__.__name__}"}
    if r.returncode != 0:
        msg = (r.stderr or r.stdout).decode(errors="replace").strip().splitlines()
        return {"available": True, "error": (msg[0] if msg else "docker system df failed")[:200]}
    rows = []
    for line in r.stdout.decode(errors="replace").splitlines()[1:]:
        parts = [p.strip() for p in line.strip().split("  ") if p.strip()]
        if len(parts) >= 5:
            rows.append({"type": parts[0], "total": parts[1], "active": parts[2],
                         "size": parts[3], "reclaimable": parts[4]})
    return {"available": True, "rows": rows,
            "note": "report only. Review, then `docker system prune` yourself. "
                    "Docker Desktop's disk image may not shrink right away."}


def tm_report(cfg):
    if sys.platform != "darwin":
        return {"available": False, "reason": "not macOS"}
    exe = which(cfg.get("tmutil", "/usr/bin/tmutil"))
    if not exe:
        return {"available": False, "reason": "tmutil not found"}
    try:
        r = run([exe, "listlocalsnapshots", "/"], timeout=30)
    except (OSError, subprocess.TimeoutExpired) as e:
        return {"available": True, "error": e.__class__.__name__}
    if r.returncode != 0:
        return {"available": True, "error": r.stderr.decode(errors="replace").strip()[:200]}
    snaps = [l.strip() for l in r.stdout.decode(errors="replace").splitlines()
             if "com.apple.TimeMachine" in l]
    return {"available": True, "count": len(snaps), "snapshots": snaps,
            "note": "Local snapshots pin deleted data until macOS thins them. "
                    "Sizes are not exposed by tmutil."}


def worktree_report(cfg, repos, deadline=None):
    exe = which(cfg.get("git", "git"))
    out = []
    if not exe:
        return out
    for repo in repos:
        if deadline and time.time() > deadline:
            break
        try:
            r = run([exe, "--no-optional-locks", "-C", repo, "worktree", "list", "--porcelain"], timeout=20)
        except (OSError, subprocess.TimeoutExpired):
            continue
        if r.returncode != 0:
            continue
        cur = None
        for line in r.stdout.decode(errors="replace").splitlines() + [""]:
            if line.startswith("worktree "):
                cur = {"repo": repo, "worktree": line[9:], "prunable": None}
            elif line.startswith("prunable") and cur is not None:
                cur["prunable"] = line[8:].strip() or "prunable"
            elif not line.strip():
                if cur and cur["prunable"]:
                    out.append(cur)
                cur = None
    return out


# --------------------------------------------------------------------------
# Output
# --------------------------------------------------------------------------
def render_scan(res, top=15) -> str:
    home = res["home"]
    L = []
    L.append(f"Dev Disk Scan {res['version']} (read-only, nothing was changed)")
    L.append("Roots: " + ", ".join(short(r, home) for r in res["roots"]) +
             f"   min item size: {res['settings']['min_mb']:g} MB")
    L.append(f"Free space: {gb(res['free_bytes'])} GB of {gb(res['total_bytes'])} GB  (GB = 10^9 bytes, sizes are on-disk)")
    if res["partial"]:
        L.append("NOTE: time limit reached, scan is PARTIAL")
    L.append("")
    L.append(f"{'CATEGORY':24} {'ITEMS':>5} {'SIZE':>10}  {'AGE (days)':>10}  RISK")
    for g in res["categories"]:
        age = f"{g['newest_age_days']:.0f}-{g['oldest_age_days']:.0f}"
        L.append(f"{g['category']:24} {g['items']:>5} {human(g['allocated_bytes']):>10}  {age:>10}  {g['risk']}")
    if not res["categories"]:
        L.append("(nothing above the size threshold)")
    if res["below_threshold"]:
        n = sum(v["count"] for v in res["below_threshold"].values())
        b = sum(v["allocated_bytes"] for v in res["below_threshold"].values())
        L.append(f"(+{n} smaller items below the threshold, {human(b)} total, not listed)")
    L.append("")
    L.append(f"Largest items (top {top}):")
    for it in res["items"][:top]:
        L.append(f"  {human(it['allocated_bytes']):>10}  {it['age_days']:>5.0f}d  {it['risk']:<16}  "
                 f"{short(it['path'], home)}")
        L.append(f"  {'':>10}  {'':>6}  {it['note']}")
    rep = res.get("report", {})
    L.append("")
    d = rep.get("docker")
    if d is not None:
        if not d.get("available"):
            L.append("Docker: not installed")
        elif d.get("error"):
            L.append(f"Docker: {d['error']}")
        else:
            L.append("Docker (report only):")
            for row in d["rows"]:
                L.append(f"  {row['type']:<16} size {row['size']:<10} reclaimable {row['reclaimable']}")
    t = rep.get("time_machine")
    if t is not None:
        if not t.get("available"):
            L.append(f"Time Machine local snapshots: n/a ({t.get('reason')})")
        elif t.get("error"):
            L.append(f"Time Machine local snapshots: {t['error']}")
        else:
            L.append(f"Time Machine local snapshots: {t['count']} (they pin deleted data until thinned)")
    w = rep.get("stale_git_worktrees")
    if w is not None:
        L.append(f"Stale git worktrees: {len(w)}" + (" (run `git -C <repo> worktree prune`; metadata only)" if w else ""))
        for x in w[:10]:
            L.append(f"  {short(x['repo'], home)} -> {short(x['worktree'], home)}")
    t = res["totals"]
    L.append("")
    L.append(f"Totals: {SAFE} {human(t[SAFE])} | {REVIEW} {human(t[REVIEW])} | {REPORT} {human(t[REPORT])}")
    L.append("This tool only reports. It never deletes anything.")
    return "\n".join(L)


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------
def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="diskscan.py",
        description="Dev Disk Scan: read-only report of regenerable developer junk. Never deletes anything.")
    ap.add_argument("--version", action="version", version=f"{TOOL} {VERSION}")
    ap.add_argument("--roots", nargs="+", help="folders to scan (default: ~)")
    ap.add_argument("--min-mb", type=float, help="hide items smaller than this (default 10)")
    ap.add_argument("--exclude", action="append", default=[], metavar="DIR",
                    help="never scan or list anything under DIR (repeatable)")
    ap.add_argument("--top", type=int, default=15, help="how many of the largest items to list")
    ap.add_argument("--json", action="store_true", help="print JSON instead of a table")
    ap.add_argument("--time-limit", type=float, help="stop walking after N seconds (partial scan)")
    ap.add_argument("--no-docker", action="store_true", help="skip `docker system df`")
    ap.add_argument("--no-time-machine", action="store_true", help="skip `tmutil listlocalsnapshots /`")
    ap.add_argument("--no-worktrees", action="store_true", help="skip the stale git worktree check")
    ap.add_argument("--config", help="optional JSON file overriding defaults (read only)")
    ap.add_argument("--home", help="advanced: treat this folder as the home folder (tests)")
    return ap


def main(argv=None):
    a = build_parser().parse_args(argv)
    try:
        cfg = load_config(a.config)
        if a.time_limit:
            cfg["time_limit_s"] = a.time_limit
        if a.exclude:
            cfg["extra_deny"] = list(cfg.get("extra_deny") or []) + a.exclude
        if a.no_docker:
            cfg["check_docker"] = False
        if a.no_time_machine:
            cfg["check_time_machine"] = False
        if a.no_worktrees:
            cfg["check_git_worktrees"] = False
        res = scan(cfg, roots=a.roots, home=a.home, min_mb=a.min_mb)
    except ScanError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    print(json.dumps(res, indent=2) if a.json else render_scan(res, a.top))
    return 0


if __name__ == "__main__":
    sys.exit(main())
