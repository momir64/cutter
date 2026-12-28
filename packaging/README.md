# cutter packaging — installers for non-technical users

The goal: a user double-clicks one file, installs, launches, and clicks **Set Up
Access** once — no Terminal, no commands. Windows gets a real installer today; macOS
and Linux packaging below is partly aspirational — see the notes in each section for
what CI actually produces right now versus what still has to be built/run by hand.

| OS | Artifact | Driver | Privilege on first run |
|----|----------|--------|------------------------|
| Windows | `cutter-setup.exe` (Inno Setup) | **Npcap** bundled + silent-installed | UAC (installer + app manifest) |
| macOS | `cutter-<ver>.dmg` (drag → Applications) — build it with `create_dmg.sh` below; CI itself only zips the `.app` | libpcap (built in) | native password prompt → relaunch as admin, **or** install background helper |
| Linux | plain `cutter` binary — no AppImage/`.deb` exists yet | libpcap | PolicyKit (`pkexec`) or `setcap` |

The build itself is `python build.py` (PyInstaller). Packaging wraps its output.

---

## macOS — `.dmg`

```bash
python build.py                       # → dist/cutter.app
# (optional, needs a Developer ID — see Signing below)
packaging/macos/create_dmg.sh         # → dist/cutter-<ver>.dmg
```

`create_dmg.sh` stages the app next to an `/Applications` symlink and builds a
compressed UDZO image — the familiar "drag to Applications" installer. Note this is
a manual/local step: `build-release.yml` only zips the `.app` (`cutter-<ver>-macOS.zip`)
for its release artifact; nothing in CI runs `create_dmg.sh` yet.

**Privilege.** cutter can't touch `/dev/bpf*` as a normal user. First launch shows
**Set Up Access**:
- **Grant Administrator Access** → one macOS password prompt, cutter relaunches with
  root (works immediately, unsigned).
- **Install Background Helper** → installs `com.arpcut.helper` as a LaunchDaemon
  (root), the Wireshark/Little-Snitch model, so it just works every launch.

**Signing / notarization (optional, for zero Gatekeeper friction).** Requires an
Apple Developer ID. The Hardened Runtime does **not** block BPF.
```bash
codesign --deep --force --options runtime \
  --entitlements packaging/macos/entitlements.plist \
  --sign "Developer ID Application: <you>" dist/cutter.app
xcrun notarytool submit dist/cutter-<ver>.dmg --keychain-profile <profile> --wait
xcrun stapler staple dist/cutter-<ver>.dmg
```
Today the helper daemon is just the signed app binary itself, invoked with
`--helper` (see `privilege.install.helper_argv`) — no separate helper executable is
built or shipped, signed or not. Registering it via `SMAppService` instead would turn
"Set Up Access" into a single system prompt, but that isn't implemented yet.

---

## Windows — `Setup.exe`

```bat
python build.py                                  :: → dist\cutter.exe
:: put the Npcap installer here first (https://npcap.com):
::   packaging\windows\vendor\npcap.exe
iscc /DMyAppVersion=<ver> packaging\windows\cutter.iss   :: → dist\cutter-setup.exe
```

`build.py` runs this `iscc` step for you automatically when Inno Setup is on `PATH`
— see the main `README.md`'s "Build installers" section.

`cutter.iss` (Inno Setup 6):
- installs to Program Files, creates Start-menu / optional desktop shortcuts,
- **silently installs Npcap** (`/S /winpcap_mode=yes`) only if the `npcap` service
  is absent,
- requests admin (`PrivilegesRequired=admin`; the app exe also carries a
  `--uac-admin` manifest from `build.py`),
- on uninstall runs `cutter.exe --flush-firewall` to remove leftover `arpcut_*`
  rules (the firewall-rule prefix itself is still `arpcut_`, unrelated to the
  cutter rename — see `tools/firewall.py`).

Code-sign `cutter.exe` and the Setup with an EV/OV cert to avoid SmartScreen/AV
false positives — network tools reliably trip them.

---

## Linux — AppImage / `.deb`

Build the binary with `python build.py` (→ `dist/cutter`); CI uploads exactly that
raw binary today, nothing more. To actually ship an AppImage (via `linuxdeploy`) or
a `.deb`, still to be wired up, install `packaging/linux/arpcut.desktop` and an
icon into the standard paths — that file is itself a pre-rename leftover (`Exec=`,
`Icon=` and `Name=` all still say `arpcut`/`ArpCut`), so rename it to `cutter` and
update those fields before using it in a real package.

**Privilege.** First launch → **Set Up Access**:
- **Grant Administrator Access** → `pkexec` relaunch, or
- **Install Background Helper** → `pkexec setcap cap_net_raw,cap_net_admin+ep` on the
  interpreter/binary.

A `.deb` may run the `setcap` step in `postinst`.

---

## Uninstall hygiene (every OS)

`--flush-firewall` (`cutter.exe --flush-firewall` on Windows, `cutter --flush-firewall`
on macOS/Linux; works headless everywhere) removes every cutter firewall rule:
unblocks tracked IPs/ports, clears port blocks, and clears the pf anchor. The Windows
uninstaller calls it automatically; document the macOS helper removal (`launchctl
bootout` + delete the LaunchDaemon plist — see `privilege.install.macos_uninstall_script`).
