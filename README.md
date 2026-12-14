# Dev Disk Scan

Find out where your disk went on a developer machine. **Read-only**: it reports, it never deletes.

Regular cleaners go after browser caches and app leftovers. On a developer's Mac most of the space goes elsewhere: dozens of `node_modules`, Rust `target/` folders, virtualenvs, Next.js caches, Xcode DerivedData, package-manager caches and Hugging Face models. This scanner finds them, measures their real size on disk, and labels each one by how safe it is to regenerate.

One file, Python 3.9+, standard library only. No installs, no accounts, no network.

## Quickstart

```sh
git clone <this repo> && cd dev-disk-scan

python3 diskscan.py                          # scan your home folder, items over 10 MB
python3 diskscan.py --roots ~/code ~/Projects --min-mb 50
python3 diskscan.py --json > scan.json       # machine-readable, for an agent or a script
```

On a big home folder a full scan can take several minutes. Scanning just the folders where your code lives is much faster.

## What it finds

| Category | Risk | Why |
|---|---|---|
| `node_modules` next to `package.json` + a lockfile (or a workspace lockfile above it) | SAFE-REGENERABLE | `npm ci` / `yarn` / `pnpm install` rebuilds it |
| `node_modules` without a lockfile or `package.json` | REVIEW | a reinstall may resolve different versions |
| `.next`, `.nuxt`, `.turbo`, `.parcel-cache` next to `package.json` | SAFE-REGENERABLE | rebuilt by the next dev/build run |
| `__pycache__`, `.pytest_cache`, `.mypy_cache`, `.ruff_cache` | SAFE-REGENERABLE | recreated automatically |
| Python venvs next to `requirements*.txt` / `pyproject.toml` / `Pipfile` / `setup.py` | SAFE-REGENERABLE | recreate from the manifest |
| venvs with no manifest next to them | REVIEW | may not be reproducible |
| Rust `target/` next to `Cargo.toml` | SAFE-REGENERABLE | `cargo build` |
| Xcode DerivedData (per project), CoreSimulator caches | SAFE-REGENERABLE | rebuilt on demand |
| iOS / watchOS / tvOS DeviceSupport (per version) | SAFE, newest is REVIEW | re-copied from the device when it next connects |
| Xcode Archives, simulator devices | REPORT-ONLY | archives hold dSYMs for shipped builds |
| pip, npm, Yarn, Homebrew, Go build, CocoaPods, Gradle caches | SAFE-REGENERABLE | download caches |
| pnpm store, `~/.m2/repository` | REVIEW | pnpm hard-links into its store; `.m2` may hold locally installed artifacts |
| Hugging Face hub cache (per model) | REVIEW | large re-downloads; gated models need your token |
| Ollama models | REPORT-ONLY | use `ollama rm` |
| Docker (`docker system df`) | REPORT-ONLY | run `docker system prune` yourself |
| Time Machine local snapshots (`tmutil listlocalsnapshots /`) | REPORT-ONLY | they pin deleted data until macOS thins them |
| Stale git worktrees | REPORT-ONLY | `git worktree prune` |
| Logs over 100 MB | REVIEW | check what writes them first |

Each row shows its **size on disk** (allocated bytes, hard links counted once), **age** (days since anything inside changed) and a note. Anything with files tracked by git inside is downgraded to REVIEW, and so is any folder that contains a `.env`, an SSH key or a keychain. SAFE items inside a repo with uncommitted changes get a note telling you so.

## Read-only, and what it never looks at

- **No delete code.** There is no `plan`, `apply`, `--yes` or `--delete` here. A test greps the source for every file-mutating call (`remove`, `unlink`, `rmtree`, `rename`, `chmod`, `open(..., "w")`, ...) and fails if one appears. The only subprocesses are read-only listings: `git status`, `git ls-files`, `git worktree list`, `docker system df`, `tmutil listlocalsnapshots`.
- **Tree hash before/after.** The tests build a synthetic home folder, SHA-256 every path, mode, size, mtime and file content, run the scanner in text and JSON mode, and require the hash to be identical.
- **Never followed:** symlinks, other volumes / mount points.
- **Never scanned or listed:** `/System`, `/Library`, `/Applications`, `/usr`, `/opt` and other system paths; `~/Documents`, `~/Desktop`, `~/Pictures`, `~/Movies`, `~/Music`; iCloud Drive and `~/Library/CloudStorage`; Keychains, Mail, Messages, app Containers; anything in `~/Library` that isn't a known cache location; `.git`, `.ssh`, `.gnupg`; external volumes unless you pass one as a root. Add your own with `--exclude DIR`.

## Sample output

A real run against the **synthetic test fixture**, not a real machine: a tiny fake home folder built under `/tmp` by `tests/fixtures.py`, with fake `docker` and `tmutil` scripts. Sizes are kilobytes and the Docker rows are made up by the fake script.

```
$ python3 diskscan.py --config demo-config.json --home /tmp/dev-disk-scan-demo/home \
    --roots /tmp/dev-disk-scan-demo/home --min-mb 0.05 --top 8
Dev Disk Scan 0.1.0 (read-only, nothing was changed)
Roots: ~   min item size: 0.05 MB
Free space: 112.30 GB of 500.00 GB  (GB = 10^9 bytes, sizes are on-disk)

CATEGORY                 ITEMS       SIZE  AGE (days)  RISK
node_modules                 2     1.0 MB       10-10  SAFE-REGENERABLE
python-venv                  1     299 KB       10-10  SAFE-REGENERABLE
rust-target                  1     201 KB       10-10  SAFE-REGENERABLE
npm-cache                    1     131 KB       10-10  SAFE-REGENERABLE
pip-cache                    1     131 KB       10-10  SAFE-REGENERABLE
xcode-derived-data           1     131 KB       10-10  SAFE-REGENERABLE
js-build-cache               1     131 KB       10-10  SAFE-REGENERABLE
homebrew-cache               1      66 KB       10-10  SAFE-REGENERABLE
ios-device-support           1      66 KB       10-10  SAFE-REGENERABLE
python-venv                  1     135 KB       10-10  REVIEW
node_modules                 2     135 KB       10-10  REVIEW
huggingface-cache            1      66 KB       10-10  REVIEW
ios-device-support           1      66 KB         5-5  REVIEW
ollama-models                1      66 KB       10-10  REPORT-ONLY
xcode-archives               1      66 KB       10-10  REPORT-ONLY
(+6 smaller items below the threshold, 197 KB total, not listed)

Largest items (top 8):
      786 KB     10d  SAFE-REGENERABLE  ~/code/webapp/node_modules
                      reinstall with your package manager
      299 KB     10d  SAFE-REGENERABLE  ~/code/pyproj/.venv
                      recreate from requirements.txt next to it
      262 KB     10d  SAFE-REGENERABLE  ~/code/dirty-repo/node_modules
                      reinstall with your package manager; its git repo has uncommitted changes: commit before removing anything
      201 KB     10d  SAFE-REGENERABLE  ~/code/rusty/target
                      rebuilt by cargo build
      135 KB     10d  REVIEW            ~/code/scratch-env/venv
                      no requirements/pyproject next to it: may not be reproducible
      131 KB     10d  SAFE-REGENERABLE  ~/.npm/_cacache
                      npm download cache
      131 KB     10d  SAFE-REGENERABLE  ~/Library/Caches/pip
                      pip download cache
      131 KB     10d  SAFE-REGENERABLE  ~/Library/Developer/Xcode/DerivedData/App-abc
                      Xcode rebuilds it; the next build of that project is slower

Docker (report only):
  Images           size 8.1GB      reclaimable 5.6GB (69%)
  Containers       size 120MB      reclaimable 100MB (83%)
  Local Volumes    size 2.3GB      reclaimable 1.1GB (47%)
  Build Cache      size 3.2GB      reclaimable 3.2GB
Time Machine local snapshots: 2 (they pin deleted data until thinned)
Stale git worktrees: 1 (run `git -C <repo> worktree prune`; metadata only)
  ~/code/webapp -> ~/code/webapp-wt

Totals: SAFE-REGENERABLE 2.2 MB | REVIEW 401 KB | REPORT-ONLY 131 KB
This tool only reports. It never deletes anything.
```

## Flags

```
--roots DIR [DIR ...]  folders to scan (default: ~)
--min-mb N             hide items smaller than N MB (default 10)
--exclude DIR          never scan or list anything under DIR (repeatable)
--top N                how many of the largest items to list (default 15)
--json                 print JSON instead of a table
--time-limit S         stop walking after S seconds; the result is marked PARTIAL
--no-docker            skip `docker system df`
--no-time-machine      skip `tmutil listlocalsnapshots /`
--no-worktrees         skip the stale git worktree check
--config FILE          optional JSON overriding defaults (roots, min_mb, extra_deny, ...)
```

Exit codes: `0` scan finished, `2` bad root (missing, or a protected folder like `/` or `~/Documents`).

## Tests

```sh
./run_tests.sh        # or: python3 -m unittest -v tests.test_diskscan
```

24 tests. Each builds a fresh synthetic home folder (a few MB, real git repos, a stale worktree, symlinks that escape the root, planted junk inside `Documents`/iCloud/`.ssh`) under `$TMPDIR` and removes it afterwards. `docker` and `tmutil` are fake scripts that only log their arguments. Covered: the tree-hash read-only proof, the source scan for mutating calls, the allow-list of subprocess commands, 23 fixture paths with their expected category and risk, exact byte counts, the denylist, symlinks, thresholds, `--roots`, `--exclude`, JSON and text output.

## Want it to clean up too?

**[Dev Disk Reclaimer ($20)](https://graveworks.gumroad.com/l/disk-reclaimer)** adds the safety-checked plan/apply with receipts, guard mode and the agent skill:

- **plan / apply with receipts**: writes a plan with exact paths you can edit, then deletes only SAFE-REGENERABLE items after re-checking each one right before the delete (denylist, symlinks, growth, recent writes, git tracked/dirty state, `lsof` in-use check), and writes a receipt with bytes and free space before/after.
- **guard mode**: a scheduled job that caps runaway logs, thins Time Machine local snapshots when space is low, and prints an ALERT line below your floor.
- **agent skill and prompts** for Hermes Agent or Claude Code: the agent scans, shows you the plan, and stops until you say yes.

Get it here: https://graveworks.gumroad.com/l/disk-reclaimer

More agent kits: https://www.grave.works

## Honest limits

- "Regenerable" is inferred from files next to the folder (lockfile, `package.json`, `pyproject.toml`, `Cargo.toml`). It can't know if a lockfile is stale or if you hand-edited something inside `node_modules`.
- Sizes are what's on disk now. Free space after a cleanup can move less: APFS clones and hard links share blocks, and Time Machine local snapshots hold deleted data until they're thinned.
- Tested on macOS with APFS. The project-level categories work on Linux; the Xcode, Time Machine and `~/Library` rows don't apply there. Windows isn't supported.

## License

MIT. See [LICENSE](LICENSE).
