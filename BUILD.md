# Building cutter

## Prerequisites

### All Platforms
- Python 3.10+
- PyInstaller 5.x+
- `pip install -r requirements.txt`

### Windows
- **Npcap** — download from [nmap.org/npcap](https://nmap.org/npcap/) (required for raw packet capture)
- Visual Studio Build Tools (only if compiling `restart.c`)
- Admin privileges for testing (ARP spoofing requires it)

### macOS
- **libpcap** (bundled with macOS)
- Xcode command line tools: `xcode-select --install`
- `exe/icon.icns` is already checked in — no manual `.ico` → `.icns` conversion needed
- Run with `sudo` for full functionality (BPF access), or use the in-app
  **Set Up Access** flow instead

### Linux
- **libpcap-dev**: `sudo apt install libpcap-dev` (Debian/Ubuntu)
- Run with `sudo` for raw socket access, or use the in-app **Set Up Access** flow

## Building

```bash
# Install dependencies
pip install -r requirements.txt

# Build for current platform
python build.py
```

## Output

| Platform | Output | Notes |
|----------|--------|-------|
| Windows | `dist/cutter.exe` | Single-file, UAC admin prompt; `build.py` also builds `dist/cutter-setup.exe` if Inno Setup (`iscc`) is on `PATH` |
| macOS | `dist/cutter.app` | App bundle directory; wrap it with `python build.py --dmg` → `dist/cutter-<ver>.dmg` |
| Linux | `dist/cutter` | Single-file binary |

## Version Bumping

cutter uses 0-versioning: the major version stays `0` forever, so only `minor` and
`patch` ever move. The version string lives in `src/constants.py` as `__version__`,
but don't edit it by hand — bump it with `build.py`:

```bash
python build.py --bump          # patch: 0.3.0 -> 0.3.1 (default)
python build.py --bump minor    # minor: 0.3.0 -> 0.4.0
```

This rewrites `constants.py` in place (nothing else — no commit, tag, or push).
Commit it, tag `v<version>`, and push the tag to trigger `build-release.yml`:

```bash
git commit -am "Bump version to <version>"
git tag v<version> && git push origin v<version>
```

Or skip the local steps entirely and run the **Bump Version** GitHub Actions
workflow (`workflow_dispatch`, pick `patch`/`minor`) — it bumps, commits, tags, and
pushes for you, which is what actually kicks off `build-release.yml`.
