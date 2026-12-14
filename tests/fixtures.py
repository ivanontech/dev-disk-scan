"""Builds a small synthetic home folder for the tests (a few MB).

Everything lives under a fresh temp dir in $TMPDIR and is removed by the tests.
Nothing here ever touches the real home folder.
"""
import os
import shutil
import stat
import subprocess
import tempfile
import time

OLD = time.time() - 10 * 86400  # fixtures look 10 days old

GIT = ["git", "-c", "user.email=test@example.invalid", "-c", "user.name=test",
       "-c", "commit.gpgsign=false", "-c", "init.defaultBranch=main", "-c", "core.hooksPath=/dev/null"]


def git(repo, *args):
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    subprocess.run(GIT + ["-C", repo] + list(args), check=True, capture_output=True, env=env)


def write(path, size=0, text=None):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        if text is not None:
            f.write(text.encode())
        else:
            f.write(os.urandom(size))  # random so APFS can't compress it away
    return size if text is None else len(text.encode())


def fill(d, n_files=4, size=64 * 1024):
    total = 0
    for i in range(n_files):
        total += write(os.path.join(d, f"pkg{i}", f"file{i}.bin"), size)
    return total


def age_tree(root, when=OLD):
    for dp, dns, fns in os.walk(root, topdown=False):
        for n in fns + dns:
            try:
                os.utime(os.path.join(dp, n), (when, when), follow_symlinks=False)
            except (OSError, NotImplementedError):
                pass
    os.utime(root, (when, when))


def make_fake_bin(bindir):
    """Fake tmutil and docker that record their arguments instead of doing anything."""
    os.makedirs(bindir, exist_ok=True)
    calls = os.path.join(bindir, "calls.log")
    tm = os.path.join(bindir, "tmutil")
    with open(tm, "w") as f:
        f.write(f"""#!/bin/sh
echo "tmutil $*" >> "{calls}"
if [ "$1" = "listlocalsnapshots" ]; then
  echo "Snapshots for disk /:"
  echo "com.apple.TimeMachine.2026-12-01-101010.local"
  echo "com.apple.TimeMachine.2026-12-02-101010.local"
fi
exit 0
""")
    dk = os.path.join(bindir, "docker")
    with open(dk, "w") as f:
        f.write(f"""#!/bin/sh
echo "docker $*" >> "{calls}"
if [ "$1 $2" = "system df" ]; then
  echo "TYPE            TOTAL     ACTIVE    SIZE      RECLAIMABLE"
  echo "Images          12        3         8.1GB     5.6GB (69%)"
  echo "Containers      4         1         120MB     100MB (83%)"
  echo "Local Volumes   6         2         2.3GB     1.1GB (47%)"
  echo "Build Cache     40        0         3.2GB     3.2GB"
  exit 0
fi
echo "refusing: fake docker only answers 'system df'" >&2
exit 1
""")
    for p in (tm, dk):
        os.chmod(p, 0o755)
    return {"tmutil": tm, "docker": dk, "calls": calls}


def build(base=None):
    """Return a dict describing the fixture. base defaults to a new temp dir."""
    base = os.path.realpath(base or tempfile.mkdtemp(prefix="diskscan-fixture-", dir=os.environ.get("TMPDIR")))
    home = os.path.join(base, "home")
    outside = os.path.join(base, "outside")
    fx = {"base": base, "home": home, "outside": outside, "sizes": {}}
    S = fx["sizes"]
    os.makedirs(home)

    # clean git repo with an ignored node_modules + .next cache -> SAFE
    js = os.path.join(home, "code", "webapp")
    write(os.path.join(js, "package.json"), text='{"name":"webapp"}\n')
    write(os.path.join(js, "package-lock.json"), text='{"lockfileVersion":3,"packages":{}}\n')
    write(os.path.join(js, ".gitignore"), text="node_modules/\n.next/\n")
    write(os.path.join(js, "src", "index.js"), text="console.log('hi')\n")
    S["webapp/node_modules"] = fill(os.path.join(js, "node_modules"), 6, 128 * 1024)
    S["webapp/.next"] = fill(os.path.join(js, ".next", "cache"), 2, 64 * 1024)
    git(js, "init", "-q")
    git(js, "add", "-A")
    git(js, "commit", "-qm", "init")
    fx["webapp"] = js

    # stale worktree (directory removed by hand -> `git worktree list` says prunable)
    wt = os.path.join(home, "code", "webapp-wt")
    git(js, "worktree", "add", "-q", wt)
    shutil.rmtree(wt)

    # git repo with uncommitted changes -> SAFE, with a note
    dirty = os.path.join(home, "code", "dirty-repo")
    write(os.path.join(dirty, "package.json"), text='{"name":"dirty"}\n')
    write(os.path.join(dirty, "yarn.lock"), text="# yarn\n")
    write(os.path.join(dirty, ".gitignore"), text="node_modules/\n")
    write(os.path.join(dirty, "app.js"), text="v1\n")
    git(dirty, "init", "-q")
    git(dirty, "add", "-A")
    git(dirty, "commit", "-qm", "init")
    write(os.path.join(dirty, "app.js"), text="v2 uncommitted work\n")
    S["dirty/node_modules"] = fill(os.path.join(dirty, "node_modules"), 4, 64 * 1024)
    fx["dirty"] = dirty

    # repo where a __pycache__ is (wrongly) committed -> REVIEW
    tracked = os.path.join(home, "code", "tracked-cache")
    write(os.path.join(tracked, "mod.py"), text="x = 1\n")
    write(os.path.join(tracked, "__pycache__", "mod.cpython-39.pyc"), 32 * 1024)
    git(tracked, "init", "-q")
    git(tracked, "add", "-A")
    git(tracked, "commit", "-qm", "init")
    fx["tracked"] = tracked

    # python project: venv with requirements.txt (SAFE) + caches (SAFE)
    py = os.path.join(home, "code", "pyproj")
    write(os.path.join(py, "requirements.txt"), text="requests\n")
    write(os.path.join(py, ".venv", "pyvenv.cfg"), text="home = /usr/bin\n")
    S["pyproj/.venv"] = fill(os.path.join(py, ".venv", "lib"), 3, 96 * 1024) + len("home = /usr/bin\n")
    S["pyproj/__pycache__"] = write(os.path.join(py, "__pycache__", "a.pyc"), 48 * 1024)
    S["pyproj/.pytest_cache"] = write(os.path.join(py, ".pytest_cache", "v", "cache.bin"), 16 * 1024)
    fx["pyproj"] = py

    # venv without any requirements file -> REVIEW
    lone = os.path.join(home, "code", "scratch-env", "venv")
    write(os.path.join(lone, "pyvenv.cfg"), text="home = /usr/bin\n")
    fill(os.path.join(lone, "lib"), 2, 64 * 1024)
    fx["lone_venv"] = lone

    # node_modules with no package.json -> REVIEW
    orphan = os.path.join(home, "code", "orphan", "node_modules")
    fill(orphan, 2, 32 * 1024)
    fx["orphan_nm"] = orphan

    # node_modules that contains a .env file -> REVIEW (protected file inside)
    envp = os.path.join(home, "code", "has-env")
    write(os.path.join(envp, "package.json"), text="{}\n")
    write(os.path.join(envp, "package-lock.json"), text="{}\n")
    fill(os.path.join(envp, "node_modules"), 2, 32 * 1024)
    write(os.path.join(envp, "node_modules", "pkg0", ".env"), text="TOKEN=fake-not-a-secret\n")
    fx["env_nm"] = os.path.join(envp, "node_modules")

    # rust target/ -> SAFE
    rs = os.path.join(home, "code", "rusty")
    write(os.path.join(rs, "Cargo.toml"), text="[package]\nname='rusty'\n")
    write(os.path.join(rs, "target", "CACHEDIR.TAG"), text="Signature: 8a477f597d28d172789f06886806bc55\n")
    S["rusty/target"] = fill(os.path.join(rs, "target", "debug"), 3, 64 * 1024) + 44
    fx["rusty"] = rs

    # symlinks that escape the root (never followed)
    write(os.path.join(outside, "victim", "package.json"), text="{}\n")
    write(os.path.join(outside, "victim", "package-lock.json"), text="{}\n")
    fill(os.path.join(outside, "victim", "node_modules"), 2, 32 * 1024)
    fill(os.path.join(outside, "victim2"), 1, 16 * 1024)
    lk = os.path.join(home, "code", "linked")
    write(os.path.join(lk, "package.json"), text="{}\n")
    write(os.path.join(lk, "package-lock.json"), text="{}\n")
    os.symlink(os.path.join(outside, "victim", "node_modules"), os.path.join(lk, "node_modules"))
    os.symlink(os.path.join(outside, "victim"), os.path.join(home, "code", "escape"))
    write(os.path.join(home, "code", "linkcache", "package.json"), text="{}\n")
    os.symlink(os.path.join(outside, "victim2"), os.path.join(home, "code", "linkcache", ".turbo"))
    fx["sym_nm"] = os.path.join(lk, "node_modules")

    # denylisted folders that contain SAFE-looking junk
    deny = {}
    for rel in ["Documents/proj", "Desktop/proj", "Pictures/proj", "Movies/proj", "Music/proj",
                "Library/Mobile Documents/com~apple~CloudDocs/proj"]:
        d = os.path.join(home, rel)
        write(os.path.join(d, "package.json"), text="{}\n")
        write(os.path.join(d, "package-lock.json"), text="{}\n")
        fill(os.path.join(d, "node_modules"), 1, 16 * 1024)
        deny[rel] = os.path.join(d, "node_modules")
    write(os.path.join(home, ".ssh", "id_ed25519"), text="not a real key\n")
    write(os.path.join(home, ".ssh", "__pycache__", "x.pyc"), 1024)
    deny[".ssh"] = os.path.join(home, ".ssh")
    write(os.path.join(home, "code", ".env"), text="FAKE=1\n")
    deny[".env"] = os.path.join(home, "code", ".env")
    deny[".git"] = os.path.join(js, ".git")
    write(os.path.join(home, "Library", "Keychains", "login.keychain-db"), text="fake\n")
    deny["Keychains"] = os.path.join(home, "Library", "Keychains")
    fx["deny"] = deny

    # known per-user caches (home-relative locations)
    L = os.path.join(home, "Library")
    S["pip-cache"] = fill(os.path.join(L, "Caches", "pip"), 2, 64 * 1024)
    S["npm-cache"] = fill(os.path.join(home, ".npm", "_cacache"), 2, 64 * 1024)
    S["homebrew-cache"] = fill(os.path.join(L, "Caches", "Homebrew"), 1, 64 * 1024)
    fill(os.path.join(L, "Developer", "Xcode", "DerivedData", "App-abc"), 2, 64 * 1024)
    fill(os.path.join(L, "Developer", "Xcode", "Archives", "2026-01-01"), 1, 64 * 1024)
    fill(os.path.join(L, "Developer", "Xcode", "iOS DeviceSupport", "17.0 (21A1)"), 1, 64 * 1024)
    fill(os.path.join(L, "Developer", "Xcode", "iOS DeviceSupport", "18.2 (22C1)"), 1, 64 * 1024)
    fill(os.path.join(L, "Developer", "CoreSimulator", "Caches"), 1, 32 * 1024)
    fill(os.path.join(home, ".cache", "huggingface", "hub", "models--org--tiny"), 1, 64 * 1024)
    fill(os.path.join(home, ".ollama", "models", "blobs"), 1, 64 * 1024)
    fill(os.path.join(home, ".gradle", "caches"), 1, 32 * 1024)
    fill(os.path.join(home, ".m2", "repository"), 1, 32 * 1024)
    # an unknown ~/Library folder (must never be reported)
    fill(os.path.join(L, "Application Support", "SomeApp", "node_modules"), 1, 16 * 1024)
    write(os.path.join(L, "Application Support", "SomeApp", "package.json"), text="{}\n")
    write(os.path.join(L, "Application Support", "SomeApp", "package-lock.json"), text="{}\n")
    fx["unknown_library_nm"] = os.path.join(L, "Application Support", "SomeApp", "node_modules")

    # logs
    write(os.path.join(L, "Logs", "big.log"), 600 * 1024)
    write(os.path.join(L, "Logs", "small.log"), 10 * 1024)
    write(os.path.join(outside, "outside.log"), 600 * 1024)
    os.symlink(os.path.join(outside, "outside.log"), os.path.join(L, "Logs", "link.log"))
    write(os.path.join(home, "code", "webapp-server.log"), 600 * 1024)

    age_tree(base)
    # the newest iOS DeviceSupport version is probably the phone you use now
    newer = time.time() - 5 * 86400
    ds_new = os.path.join(L, "Developer", "Xcode", "iOS DeviceSupport", "18.2 (22C1)")
    age_tree(ds_new, newer)
    fx["ds_old"] = os.path.join(L, "Developer", "Xcode", "iOS DeviceSupport", "17.0 (21A1)")
    fx["ds_new"] = ds_new
    fx["bin"] = make_fake_bin(os.path.join(base, "bin"))
    return fx


def tree_bytes(path):
    t = 0
    for dp, dns, fns in os.walk(path):
        for n in fns:
            st = os.lstat(os.path.join(dp, n))
            if stat.S_ISREG(st.st_mode):
                t += st.st_size
    return t
