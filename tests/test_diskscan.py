"""Dev Disk Scan tests. Synthetic fixtures only, built in $TMPDIR and removed afterwards.

tmutil and docker are replaced by fake scripts that only log their arguments.
"""
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stdout, redirect_stderr

HERE = os.path.dirname(os.path.abspath(__file__))
KIT = os.path.dirname(HERE)
sys.path.insert(0, KIT)
sys.path.insert(0, HERE)

import diskscan as D  # noqa: E402
import fixtures as F  # noqa: E402

SCRIPT = os.path.join(KIT, "diskscan.py")


def tree_digest(root):
    """SHA-256 over every path, mode, size, mtime and file content under root (symlinks not followed)."""
    h = hashlib.sha256()
    for dp, dns, fns in os.walk(root):
        dns.sort()
        for n in sorted(dns + fns):
            p = os.path.join(dp, n)
            st = os.lstat(p)
            h.update(f"{os.path.relpath(p, root)}|{st.st_mode}|{st.st_size}|{st.st_mtime_ns}\n".encode())
            if os.path.islink(p):
                h.update(os.readlink(p).encode())
            elif os.path.isfile(p):
                with open(p, "rb") as f:
                    h.update(hashlib.sha256(f.read()).digest())
    return h.hexdigest()


class Base(unittest.TestCase):
    def setUp(self):
        self.fx = F.build()
        self.base = self.fx["base"]
        self.home = self.fx["home"]
        self.cfg_path = os.path.join(self.base, "config.json")
        with open(self.cfg_path, "w") as f:
            json.dump({"roots": [self.home], "min_mb": 0, "log_min_mb": 0.5,
                       "tmutil": self.fx["bin"]["tmutil"], "docker": self.fx["bin"]["docker"]}, f)
        self.cfg = D.load_config(self.cfg_path)

    def tearDown(self):
        shutil.rmtree(self.base, ignore_errors=True)

    def cli(self, *args):
        return subprocess.run([sys.executable, SCRIPT] + list(args), capture_output=True, text=True, timeout=300)

    def calls(self):
        p = self.fx["bin"]["calls"]
        if not os.path.exists(p):
            return []
        with open(p) as f:
            return [l.strip() for l in f if l.strip()]

    def by_path(self, res):
        return {i["path"]: i for i in res["items"]}


# ---------------------------------------------------------------- read-only guarantee
class TestReadOnly(Base):
    def test_tree_hash_unchanged_by_scan(self):
        """Hash the whole fixture (home + outside, contents included) before and after every scan mode."""
        digest = lambda: (tree_digest(self.home), tree_digest(self.fx["outside"]))
        before = digest()
        r = self.cli("--config", self.cfg_path, "--home", self.home, "--roots", self.home, "--min-mb", "0")
        self.assertEqual(r.returncode, 0, r.stderr)
        r = self.cli("--config", self.cfg_path, "--home", self.home, "--roots", self.home, "--json")
        self.assertEqual(r.returncode, 0, r.stderr)
        json.loads(r.stdout)
        D.scan(self.cfg, home=self.home)
        self.assertEqual(before, digest(), "scan changed something on disk")

    def test_no_new_files_anywhere_in_base(self):
        before = sorted(os.path.relpath(os.path.join(dp, n), self.base)
                        for dp, dns, fns in os.walk(self.base) for n in dns + fns
                        if not n == "calls.log")
        self.cli("--config", self.cfg_path, "--home", self.home, "--roots", self.home, "--min-mb", "0")
        after = sorted(os.path.relpath(os.path.join(dp, n), self.base)
                       for dp, dns, fns in os.walk(self.base) for n in dns + fns
                       if not n == "calls.log")
        self.assertEqual(before, after)

    def test_source_has_no_mutating_calls(self):
        with open(SCRIPT) as f:
            src = f.read()
        for bad in ("os.remove", "os.unlink", "os.rmdir", "os.rename", "os.replace", "os.chmod", "os.chown",
                    "os.makedirs", "os.mkdir", "os.truncate", "os.utime", "os.symlink", "os.link",
                    "shutil.rmtree", "shutil.move", "shutil.copy", ".unlink(", ".rmdir(", ".write_text(",
                    ".write_bytes(", ".truncate(", "'w'", '"w"', "'wb'", '"wb"', "'a'", '"a"', "'r+b'",
                    '"r+b"', "thinlocalsnapshots", "prune\"", "delete_tree", "apply_plan"):
            self.assertNotIn(bad, src, f"diskscan.py contains {bad}")
        # the only subprocesses are read-only listings
        cmds = set(re.findall(r'run\(\[exe, ([^\]]+)\]', src))
        allowed = {'"system", "df"', '"listlocalsnapshots", "/"',
                   '"--no-optional-locks", "-C", repo, "status", "--porcelain"',
                   '"--no-optional-locks", "-C", repo, "ls-files", "-z", "--", rel',
                   '"--no-optional-locks", "-C", repo, "worktree", "list", "--porcelain"'}
        self.assertEqual(cmds, allowed)

    def test_no_delete_subcommands(self):
        for bad in ("plan", "apply", "guard", "--yes", "--delete"):
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit):
                    D.main([bad])

    def test_fake_tools_only_asked_read_only_questions(self):
        D.scan(self.cfg, home=self.home)
        calls = self.calls()
        self.assertTrue(calls)
        for c in calls:
            self.assertIn(c, ("docker system df", "tmutil listlocalsnapshots /"))


# ---------------------------------------------------------------- classification
class TestScan(Base):
    def test_categories_and_risk(self):
        by = self.by_path(D.scan(self.cfg, home=self.home))
        H, fx = self.home, self.fx
        expect = {
            f"{fx['webapp']}/node_modules": ("node_modules", D.SAFE),
            f"{fx['webapp']}/.next": ("js-build-cache", D.SAFE),
            f"{fx['pyproj']}/.venv": ("python-venv", D.SAFE),
            f"{fx['pyproj']}/__pycache__": ("python-cache", D.SAFE),
            f"{fx['pyproj']}/.pytest_cache": ("python-cache", D.SAFE),
            f"{fx['rusty']}/target": ("rust-target", D.SAFE),
            f"{fx['dirty']}/node_modules": ("node_modules", D.SAFE),
            fx["lone_venv"]: ("python-venv", D.REVIEW),
            fx["orphan_nm"]: ("node_modules", D.REVIEW),
            fx["env_nm"]: ("node_modules", D.REVIEW),
            f"{fx['tracked']}/__pycache__": ("python-cache", D.REVIEW),
            f"{H}/Library/Caches/pip": ("pip-cache", D.SAFE),
            f"{H}/.npm/_cacache": ("npm-cache", D.SAFE),
            f"{H}/Library/Caches/Homebrew": ("homebrew-cache", D.SAFE),
            f"{H}/Library/Developer/Xcode/DerivedData/App-abc": ("xcode-derived-data", D.SAFE),
            f"{H}/Library/Developer/Xcode/Archives": ("xcode-archives", D.REPORT),
            f"{H}/Library/Developer/CoreSimulator/Caches": ("coresimulator-caches", D.SAFE),
            f"{H}/.cache/huggingface/hub/models--org--tiny": ("huggingface-cache", D.REVIEW),
            f"{H}/.ollama/models": ("ollama-models", D.REPORT),
            f"{H}/.gradle/caches": ("gradle-cache", D.SAFE),
            f"{H}/.m2/repository": ("maven-repo", D.REVIEW),
            f"{H}/Library/Logs/big.log": ("oversized-logs", D.REVIEW),
            f"{H}/code/webapp-server.log": ("oversized-logs", D.REVIEW),
        }
        for p, (cat, risk) in expect.items():
            self.assertIn(p, by, f"missing {p}")
            self.assertEqual((by[p]["category"], by[p]["risk"]), (cat, risk), p)
        self.assertIn("uncommitted", by[f"{fx['dirty']}/node_modules"]["note"])
        self.assertIn("tracked by git", by[f"{fx['tracked']}/__pycache__"]["note"])
        self.assertIn(".env", by[fx["env_nm"]]["note"])
        self.assertTrue(all(9 <= by[p]["age_days"] <= 11 for p in expect), "age_days wrong")

    def test_sizes(self):
        by = self.by_path(D.scan(self.cfg, home=self.home))
        fx = self.fx
        for key, path in (("webapp/node_modules", f"{fx['webapp']}/node_modules"),
                          ("rusty/target", f"{fx['rusty']}/target"),
                          ("pyproj/.venv", f"{fx['pyproj']}/.venv"),
                          ("pip-cache", f"{self.home}/Library/Caches/pip")):
            self.assertEqual(by[path]["logical_bytes"], fx["sizes"][key], key)
            self.assertGreaterEqual(by[path]["allocated_bytes"], by[path]["logical_bytes"])

    def test_category_summary_and_totals(self):
        res = D.scan(self.cfg, home=self.home)
        risks = [g["risk"] for g in res["categories"]]
        self.assertEqual(risks, sorted(risks, key=lambda r: D.RISK_ORDER[r]))
        for r in (D.SAFE, D.REVIEW, D.REPORT):
            self.assertEqual(res["totals"][r], sum(i["allocated_bytes"] for i in res["items"] if i["risk"] == r))
        self.assertEqual(sum(g["items"] for g in res["categories"]), len(res["items"]))

    def test_device_support_newest_is_review(self):
        old, new = self.fx["ds_old"], self.fx["ds_new"]
        by = self.by_path(D.scan(self.cfg, home=self.home))
        self.assertEqual(by[new]["risk"], D.REVIEW)
        self.assertEqual(by[old]["risk"], D.SAFE)

    def test_protected_never_listed(self):
        paths = [i["path"] for i in D.scan(self.cfg, home=self.home)["items"]]
        for name, p in self.fx["deny"].items():
            self.assertFalse(any(D.under(x, p) for x in paths), f"denylisted {name} listed")
        self.assertFalse(any(D.under(x, self.fx["unknown_library_nm"]) for x in paths))
        self.assertFalse(any(D.under(x, self.fx["outside"]) for x in paths))
        self.assertNotIn(self.fx["sym_nm"], paths)
        self.assertFalse(any("/code/escape" in x or "/linkcache/" in x for x in paths))
        self.assertNotIn(f"{self.home}/Library/Logs/link.log", paths)
        self.assertNotIn(f"{self.home}/Library/Logs/small.log", paths)

    def test_reports_docker_tm_worktrees(self):
        res = D.scan(self.cfg, home=self.home)
        d = res["report"]["docker"]
        self.assertEqual([r["type"] for r in d["rows"]], ["Images", "Containers", "Local Volumes", "Build Cache"])
        if sys.platform == "darwin":
            self.assertEqual(res["report"]["time_machine"]["count"], 2)
        wt = res["report"]["stale_git_worktrees"]
        self.assertEqual(len(wt), 1)
        self.assertTrue(wt[0]["worktree"].endswith("webapp-wt"))

    def test_min_mb_threshold(self):
        res = D.scan(self.cfg, home=self.home, min_mb=0.5)
        self.assertEqual([i["path"] for i in res["items"] if i["category"] == "node_modules"],
                         [f"{self.fx['webapp']}/node_modules"])
        self.assertIn("pip-cache", res["below_threshold"])

    def test_roots_limit_scope(self):
        root = os.path.join(self.home, "code", "pyproj")
        res = D.scan(self.cfg, roots=[root], home=self.home)
        self.assertTrue(res["items"])
        self.assertTrue(all(D.under(i["path"], root) for i in res["items"]))

    def test_exclude_flag(self):
        r = self.cli("--config", self.cfg_path, "--home", self.home, "--roots", self.home, "--min-mb", "0",
                     "--json", "--exclude", os.path.join(self.home, "code"))
        self.assertEqual(r.returncode, 0, r.stderr)
        paths = [i["path"] for i in json.loads(r.stdout)["items"]]
        self.assertTrue(paths)
        self.assertFalse(any("/code/" in p for p in paths))

    def test_refuses_protected_roots(self):
        for bad in ("/", "/System", "/Applications"):
            r = self.cli("--home", self.home, "--roots", bad, "--no-docker", "--no-time-machine")
            self.assertEqual(r.returncode, 2)
            self.assertIn("refusing root", r.stderr)
        r = self.cli("--home", self.home, "--roots", os.path.join(self.home, "Documents"))
        self.assertEqual(r.returncode, 2)

    def test_text_output(self):
        r = self.cli("--config", self.cfg_path, "--home", self.home, "--roots", self.home, "--min-mb", "0")
        self.assertEqual(r.returncode, 0, r.stderr)
        for s in ["read-only", "SAFE-REGENERABLE", "REVIEW", "REPORT-ONLY", "node_modules", "Docker (report only",
                  "Stale git worktrees: 1", "never deletes anything"]:
            self.assertIn(s, r.stdout)

    def test_skip_flags(self):
        r = self.cli("--config", self.cfg_path, "--home", self.home, "--roots", self.home, "--json",
                     "--no-docker", "--no-time-machine", "--no-worktrees")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(json.loads(r.stdout)["report"], {})
        self.assertEqual(self.calls(), [])


# ---------------------------------------------------------------- pure helpers
class TestDenylist(unittest.TestCase):
    home = "/Users/someone"
    roots = ["/Users/someone"]

    def deny(self, p, roots=None):
        return D.deny_reason(p, roots or self.roots, self.home)

    def test_system_paths(self):
        for p in ["/", "/System", "/Library/Caches/x", "/Applications/Xcode.app", "/usr/local/lib/node_modules"]:
            self.assertIsNotNone(D.deny_reason(p, ["/"], self.home), p)

    def test_home_protected_folders(self):
        for rel in ["Documents/proj/node_modules", "Desktop/x/node_modules", "Music/c/.venv",
                    "Library/Mobile Documents/com~apple~CloudDocs/p/node_modules", ".ssh/__pycache__",
                    "Library/Application Support/App/node_modules"]:
            self.assertIsNotNone(self.deny(f"{self.home}/{rel}"), rel)
        self.assertIsNone(self.deny(f"{self.home}/Library/Caches/pip"))

    def test_git_env_components(self):
        self.assertIn(".git", self.deny(f"{self.home}/code/app/.git/objects"))
        self.assertIsNotNone(self.deny(f"{self.home}/code/app/.env.local"))
        self.assertIsNone(D.static_deny(f"{self.home}/code/app/.env.example", self.home))

    def test_outside_roots(self):
        self.assertIn("outside", self.deny("/tmp/x/node_modules"))
        self.assertIn("outside", self.deny(f"{self.home}/codex/node_modules", roots=[f"{self.home}/code"]))
        self.assertIsNotNone(self.deny(self.home))

    def test_external_volume_only_if_passed(self):
        self.assertIsNotNone(D.deny_reason("/Volumes/Ext/proj/node_modules", [self.home], self.home))
        self.assertIsNone(D.deny_reason("/Volumes/Ext/proj/node_modules", ["/Volumes/Ext"], self.home))

    def test_human(self):
        self.assertEqual(D.human(2.5e9), "2.50 GB")
        self.assertEqual(D.human(1.5e6), "1.5 MB")
        self.assertEqual(D.human(2000), "2 KB")

    def test_porcelain_path(self):
        self.assertEqual(D._porcelain_path("?? node_modules/"), "node_modules")
        self.assertEqual(D._porcelain_path("R  old -> new"), "new")


if __name__ == "__main__":
    unittest.main()
