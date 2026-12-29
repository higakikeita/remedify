# Windows remediation — research notes

Status: research only. remedify does not generate Windows commands today;
this document maps Windows patching onto remedify's existing concepts so a
future generator can be implemented from it. (Issue #13)

## Why Windows is not just "another package manager"

On Linux, remedify's core move is: scanner finding -> package -> fixed
version -> one package-manager command (`apt-get install pkg=version`,
`dnf update pkg`, `apk add pkg=version`, ...). Windows splits that move
across three different systems, and only one of them behaves like a
package manager:

| System | What it patches | Unit of change | Version pinning |
|---|---|---|---|
| Windows Update / WSUS / Intune | OS and Microsoft products | KB article (cumulative update, .msu/.cab) | No per-package version; you take the cumulative rollup or defer it |
| winget (Windows Package Manager) | Third-party and Microsoft Store apps | Package id (e.g. `Git.Git`) | Yes: `winget upgrade --id <id> --version <v>` |
| Chocolatey (choco) | Third-party apps, config | Package name | Yes: `choco upgrade <pkg> --version <v>` |

A scanner finding on Windows therefore needs a routing decision first:
is the vulnerable component an OS/Microsoft component (KB route), or an
installed application (winget/choco route)? Linux findings rarely need
this split because the distro package manager owns both.

## Mapping remedify concepts

### "Fixed version"

- **winget/choco:** maps directly. The scanner's fixed version becomes
  the `--version` argument, and "installed < fixed" comparisons work the
  same way as dpkg/rpm/apk today (with each ecosystem's own version
  ordering rules — winget versions are vendor-defined strings, so a
  conservative comparison is needed).
- **Windows Update:** there is no fixed *package* version. The fix is
  "install KBxxxxxxx (or any later cumulative update)". The natural
  remedify representation is `fixed = KBxxxxxxx`, with the command being
  an instruction to apply that update rather than a version pin, e.g.
  via `Install-WindowsUpdate -KBArticleID KBxxxxxxx` (PSWindowsUpdate)
  or `wusa.exe <file>.msu /quiet /norestart` for a downloaded package.
  Supersedence matters: a later cumulative update also fixes the CVE,
  so verification must accept "KB installed OR a superseding KB
  installed", not exact-match.

### "Reboot required"

Linux plans already call out reboot for kernel/libc-class updates.
On Windows this is the common case, not the exception: OS cumulative
updates almost always require a restart, and many app installers do
too. A Windows plan should therefore:

- group findings into "needs reboot" vs "no reboot" explicitly,
- emit `/norestart`-style flags plus a single planned restart step at
  the end, instead of letting each installer reboot on its own,
- treat "installed but pending reboot" as its own verify state — the
  CVE is not actually remediated until the restart completes, so the
  after-scan proof should say so rather than claim "fixed".

### Backports and "already fixed"

The Linux backport problem (distro ships the fix without bumping the
upstream version) has a Windows analogue: a CVE can be fixed by a
cumulative update whose KB number does not mention the CVE in the
scanner output, and scanners differ in whether they report the KB, the
component version, or both. The generator should prefer KB identity
over file-version comparison for OS components.

### EOL

remedify's EOL warnings map to Windows lifecycle dates (end of support
for a Windows release / servicing channel). An EOL Windows release
receives no cumulative updates, so findings on it are "unfixed by
design" and should surface like today's EOL-distro banner, with the
remediation being an OS upgrade, not a patch command.

## What a future Windows generator would need

1. **Input:** scanner findings that distinguish OS components from
   installed applications, ideally carrying KB ids for the former and
   winget/choco ids for the latter. Trivy/Grype Windows support and
   Sysdig host scans are the inputs to evaluate first.
2. **Routing:** KB route vs winget route vs choco route, with an
   explicit "unclassified — surfaced, no command" bucket for findings
   that cannot be routed (same never-silently-drop rule as today).
3. **Command emission:** PowerShell-flavoured output (the shell format
   analogue), non-interactive flags, deferred single reboot.
4. **Verification:** KB presence (including supersedence), app version
   comparison, and a distinct pending-reboot state.
5. **Tests:** fixture scans for each route, mirroring `examples/`,
   before any real-machine claims.

## Open questions

- Is Intune/WSUS-managed fleet patching in scope, or only
  single-machine / unmanaged hosts? The plan output differs (policy
  assignment vs local command).
- Should winget be preferred over choco when both can fix an app, or
  should the generator follow whichever manager installed it?
- How should Microsoft Store app updates (no version pinning) be
  represented — as KB-like "take latest" instructions?

## Non-goals for a first implementation

- No driver/firmware updates.
- No registry-editing "mitigation" workarounds; remedify emits upgrade
  commands, not configuration tweaks.
- No silent reboots, ever.
