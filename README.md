# gapwatch

**A read-only Windows security auditor that covers the gaps Microsoft Defender Antivirus leaves open.**

> 🚧 **Status: early development.** Nothing here works yet. This is also a learning project: I'm using it to learn Go, so the roadmap below lists the Go concepts each milestone teaches.

`gapwatch` scans a Windows 10/11 machine for *vulnerabilities and weak settings*: outdated or unsupported software, unsafe OS configuration, weak Defender settings, exposed network services and passwords or keys left lying around on disk. It reports what it finds and how to fix it. It does not change anything on your machine.

It is **not** an antivirus and doesn't try to replace one.

---

## Why this exists

Microsoft Defender Antivirus, the antivirus built into Windows, is a good malware scanner. But it looks for *malicious files and behavior*, not for *weaknesses an attacker could use*. On a typical home or small-business PC, nothing checks:

- whether installed third-party apps (browsers, Zoom, Java, 7-Zip, Adobe Reader…) have known security holes or are past end of life
- whether risky Windows features like SMBv1, LLMNR or WDigest are turned on
- whether Defender itself is configured well (broad exclusions, Tamper Protection off, out-of-date definitions)
- which services are listening on the network, and whether firewall rules are too open
- whether passwords, cloud credentials or private keys are sitting in plain-text files

Microsoft does sell vulnerability management, but only in its paid business plans, and some features need an extra add-on. `gapwatch` aims to give everyone else a free, open-source, local alternative.

`gapwatch` is designed to run **alongside** Defender. It never registers as an antivirus. Windows turns Defender off when another antivirus registers, and that would defeat the purpose.

---

## Design principles

| Principle                       | What it means                                                                                                                       |
| ------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------- |
| **Read-only**             | `gapwatch` reports and suggests fixes. It never changes a setting, deletes a file or installs anything.                           |
| **Offline by default**    | Scans never use the network. Vulnerability data is downloaded only when you run `gapwatch update-data`. Nothing is ever uploaded. |
| **Works without admin**   | Runs every check it can as a standard user, then lists the checks it skipped and why.                                               |
| **Secrets stay secret**   | The secrets scanner reports the file and line, with the value hidden (`AKIA****WXYZ`). It never prints full secrets.              |
| **Explain every finding** | Each finding says what's wrong, why it matters and how to fix it.                                                                   |
| **Easy to extend**        | Each check is a small, separate Go type. Adding a check shouldn't require understanding the whole codebase.                         |

---

## Planned usage

```text
gapwatch scan                               # run every check, print a table
gapwatch scan --format json -o report.json  # machine-readable output
gapwatch scan --category defender           # run one category
gapwatch scan --only WIN-CRED-002           # run one check
gapwatch list                               # list all checks with descriptions
gapwatch update-data                        # download EOL / KEV / CVE data (the only command that uses the network)
```

Example output (illustrative):

```text
gapwatch 0.1.0 · DESKTOP-4F2K9 · standard user · 23 checks run, 3 skipped

SEVERITY  ID             FINDING
HIGH      WIN-CRED-002   WDigest is set to keep sign-in passwords in memory in plain text
HIGH      SW-EOL-001     Java 8 Update 202 is past end of public updates
MEDIUM    WIN-NET-001    LLMNR is enabled (allows credential relay on local networks)
MEDIUM    SEC-003        PowerShell history contains what looks like an API key (ConsoleHost_history.txt:142)
LOW       DEF-005        Blocking of potentially unwanted apps (PUA) is off

Skipped (run as administrator to include): WIN-BL-001, DEF-004, NET-SHARE-001
Run `gapwatch scan --explain` for details and fixes.
```

---

## Check catalog (planned)

Check IDs are `CATEGORY-AREA-NNN`. **Admin** means the check needs an elevated prompt to run.

### Windows hardening (`WIN`)

| ID              | Flags                                                  | Where it looks                                                                                                                            | Admin |
| --------------- | ------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------- | ----- |
| WIN-SMB-001     | SMBv1 server enabled                                   | `Win32_OptionalFeature` (`SMB1Protocol`)                                                                                              |       |
| WIN-SMB-002     | SMB signing not required                               | `HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters` → `RequireSecuritySignature`                                        |       |
| WIN-NET-001     | LLMNR enabled                                          | `HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient` → `EnableMulticast`                                                          |       |
| WIN-RDP-001     | Remote Desktop on without Network Level Authentication | `HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server` → `fDenyTSConnections`, `…\WinStations\RDP-Tcp` → `UserAuthentication` |       |
| WIN-CRED-001    | LSA protection off                                     | `HKLM\SYSTEM\CurrentControlSet\Control\Lsa` → `RunAsPPL`                                                                             |       |
| WIN-CRED-002    | WDigest set to store plain-text passwords              | `HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest` → `UseLogonCredential`                                             |       |
| WIN-UAC-001     | User Account Control disabled                          | `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System` → `EnableLUA`                                                       |       |
| WIN-PS-001      | PowerShell 2.0 engine still installed                  | `Win32_OptionalFeature` (`MicrosoftWindowsPowerShellV2Root`)                                                                          |       |
| WIN-PS-002      | PowerShell script block logging off                    | `HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging`                                                                |       |
| WIN-AUTORUN-001 | AutoRun not disabled for all drives                    | `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer` → `NoDriveTypeAutoRun`                                            |       |
| WIN-BL-001      | BitLocker off on the system drive                      | `Win32_EncryptableVolume` (`root\CIMV2\Security\MicrosoftVolumeEncryption`)                                                           | ✔    |
| WIN-ACCT-001    | Guest account enabled                                  | `Win32_UserAccount`                                                                                                                     |       |
| WIN-ACCT-002    | Local accounts whose password never expires            | `Win32_UserAccount`                                                                                                                     |       |
| WIN-UPD-001     | Windows Update paused                                  | Windows Update settings in the registry                                                                                                   |       |

### Network exposure (`NET`)

| ID            | Flags                                        | Where it looks                                               | Admin |
| ------------- | -------------------------------------------- | ------------------------------------------------------------ | ----- |
| NET-PORT-001  | Services listening on all network interfaces | `GetExtendedTcpTable` / `GetExtendedUdpTable` (iphlpapi) |       |
| NET-FW-001    | Inbound allow rules open to any address      | `MSFT_NetFirewallRule` (`root\StandardCimv2`)            |       |
| NET-SHARE-001 | Shares writable by Everyone                  | `Win32_Share` + share security descriptors                 | ✔    |

### Defender configuration (`DEF`)

| ID      | Flags                                                                                | Where it looks                                                                           | Admin |
| ------- | ------------------------------------------------------------------------------------ | ---------------------------------------------------------------------------------------- | ----- |
| DEF-001 | Real-time protection off                                                             | `MSFT_MpComputerStatus` (`root\Microsoft\Windows\Defender`)                          |       |
| DEF-002 | Tamper Protection off                                                                | `MSFT_MpComputerStatus` → `IsTamperProtected`                                       |       |
| DEF-003 | Virus definitions out of date                                                        | `MSFT_MpComputerStatus` → `AntivirusSignatureAge`                                   |       |
| DEF-004 | Overly broad exclusions (whole drives, `%TEMP%`, Downloads, user profile)          | `MSFT_MpPreference` → `ExclusionPath`, `ExclusionExtension`, `ExclusionProcess` | ✔    |
| DEF-005 | PUA blocking off                                                                     | `MSFT_MpPreference` → `PUAProtection`                                               |       |
| DEF-006 | No active antivirus at all                                                           | `AntiVirusProduct` (`root\SecurityCenter2`)                                          |       |
| DEF-007 | Scan settings that are off (email, removable drives, network files) — informational | `MSFT_MpPreference`                                                                    |       |

### Software and vulnerabilities (`SW`)

| ID         | Flags                                               | Data source                                                                                                          | Admin |
| ---------- | --------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------- | ----- |
| SW-INV-001 | Installed software inventory (informational)        | Uninstall keys: `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`, the `WOW6432Node` copy, and `HKCU` |       |
| SW-EOL-001 | Software past end of life                           | [endoflife.date](https://endoflife.date)                                                                              |       |
| SW-KEV-001 | Software with a vulnerability known to be exploited | [CISA KEV catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)                                      |       |
| SW-CVE-001 | Software with known CVEs                            | [NVD](https://nvd.nist.gov)                                                                                           |       |

### Secrets on disk (`SEC`)

| ID      | Flags                                                                  | Where it looks                                       | Admin |
| ------- | ---------------------------------------------------------------------- | ---------------------------------------------------- | ----- |
| SEC-001 | Cloud credential files (AWS, Azure, GCP)                               | Well-known config paths in the user profile          |       |
| SEC-002 | SSH private keys with no passphrase                                    | `%USERPROFILE%\.ssh`                               |       |
| SEC-003 | Secrets in PowerShell history                                          | PSReadLine `ConsoleHost_history.txt`               |       |
| SEC-004 | Known key formats and high-randomness strings in documents and scripts | Regex patterns + entropy check over the user profile |       |
| SEC-005 | Leftover setup files that can contain passwords                        | `Unattend.xml` / `sysprep` locations             | ✔    |

---

## Architecture

Every check implements one interface. Checks never call Windows directly: they get a `sysinfo.System` value and ask it for registry values and WMI results. That one rule makes every check testable on any OS.

```go
// internal/check/check.go
package check

import (
	"context"

	"github.com/Chris-LewisI/gapwatch/internal/sysinfo"
)

type Severity int

const (
	Info Severity = iota
	Low
	Medium
	High
	Critical
)

type Finding struct {
	CheckID     string            `json:"check_id"`
	Severity    Severity          `json:"severity"`
	Title       string            `json:"title"`
	Detail      string            `json:"detail"`
	Remediation string            `json:"remediation"`
	Evidence    map[string]string `json:"evidence,omitempty"`
}

type Check interface {
	ID() string
	Title() string
	NeedsAdmin() bool
	Run(ctx context.Context, sys sysinfo.System) ([]Finding, error)
}
```

```go
// internal/sysinfo/sysinfo.go
package sysinfo

import "errors"

var ErrNotFound = errors.New("not found")

type Hive int

const (
	LocalMachine Hive = iota
	CurrentUser
)

// System is everything a check is allowed to ask about the machine.
// windows.go talks to the real OS; fake.go returns canned values for tests.
type System interface {
	RegistryDWORD(hive Hive, path, name string) (uint32, error)
	RegistryString(hive Hive, path, name string) (string, error)
	RegistrySubkeys(hive Hive, path string) ([]string, error)
	WMIQuery(namespace, query string, dst any) error
	IsElevated() bool
}
```

A complete check looks like this:

```go
// internal/checks/hardening/wdigest.go
package hardening

type wdigest struct{}

func (wdigest) ID() string       { return "WIN-CRED-002" }
func (wdigest) Title() string    { return "WDigest stores plain-text passwords" }
func (wdigest) NeedsAdmin() bool { return false }

func (wdigest) Run(ctx context.Context, sys sysinfo.System) ([]check.Finding, error) {
	v, err := sys.RegistryDWORD(sysinfo.LocalMachine,
		`SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest`, "UseLogonCredential")
	if errors.Is(err, sysinfo.ErrNotFound) {
		return nil, nil // not set: safe default on Windows 8.1 and later
	}
	if err != nil {
		return nil, err
	}
	if v != 1 {
		return nil, nil
	}
	return []check.Finding{{
		CheckID:     "WIN-CRED-002",
		Severity:    check.High,
		Title:       "WDigest is set to keep sign-in passwords in memory in plain text",
		Detail:      "UseLogonCredential = 1 lets tools that read memory recover passwords.",
		Remediation: "Set UseLogonCredential to 0 or delete the value, then sign out and back in.",
	}}, nil
}
```

And its test uses the fake, so it runs on macOS and Linux too:

```go
func TestWDigest(t *testing.T) {
	tests := []struct {
		name  string
		set   bool
		value uint32
		want  int // number of findings
	}{
		{"value missing", false, 0, 0},
		{"disabled", true, 0, 0},
		{"enabled", true, 1, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fake := sysinfo.NewFake()
			if tt.set {
				fake.SetDWORD(sysinfo.LocalMachine,
					`SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest`, "UseLogonCredential", tt.value)
			}
			got, err := wdigest{}.Run(context.Background(), fake)
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != tt.want {
				t.Errorf("got %d findings, want %d", len(got), tt.want)
			}
		})
	}
}
```

### Project layout

```text
gapwatch/
├── cmd/gapwatch/
│   └── main.go                # CLI entry point and subcommands
├── internal/
│   ├── check/                 # Check interface, Finding, Severity, list of all checks
│   ├── checks/
│   │   ├── hardening/         # WIN-* checks
│   │   ├── network/           # NET-* checks
│   │   ├── defender/          # DEF-* checks
│   │   ├── software/          # SW-* checks
│   │   └── secrets/           # SEC-* checks
│   ├── sysinfo/
│   │   ├── sysinfo.go         # System interface
│   │   ├── windows.go         # //go:build windows  — real registry + WMI
│   │   ├── unsupported.go     # //go:build !windows — returns a clear error
│   │   └── fake.go            # in-memory fake for tests
│   ├── report/                # table, JSON and (later) HTML output
│   └── vulndata/              # EOL / KEV / NVD data, cached on disk
├── testdata/
├── .github/workflows/ci.yml
├── CONTRIBUTING.md
├── SECURITY.md
├── LICENSE
└── README.md
```

### Dependencies

Kept small on purpose:

- Go standard library: `flag`, `encoding/json`, `log/slog`, `regexp`, `path/filepath`, `testing`
- [`golang.org/x/sys/windows`](https://pkg.go.dev/golang.org/x/sys/windows) and its `registry` package, for registry and Win32 calls
- A WMI library such as [`github.com/yusufpapurcu/wmi`](https://github.com/yusufpapurcu/wmi)

---

## Roadmap

Each milestone is a working program, and each one teaches new Go.

- [ ] **1. Read the registry**
  CLI with a single check (SMBv1 or WDigest) that prints a result.
  *Go: modules and packages, `go build`/`go run`, the `flag` package, `x/sys/windows/registry`, returning and checking errors.*
- [ ] **2. The check framework**
  The `Check` interface, `sysinfo.System` with real and fake versions, 10–15 hardening checks, table and JSON output.
  *Go: interfaces, struct tags, `encoding/json`, build tags (`//go:build windows`), table-driven tests, `go test`, `go vet`.*
- [ ] **3. Defender settings audit**
  The `DEF-*` checks using WMI. Run without admin, skip admin-only checks cleanly and report them.
  *Go: mapping WMI results onto structs, `context` with timeouts, wrapping errors with `%w` and `errors.Is`.*
- [ ] **4. Software inventory**
  Read all three Uninstall locations, remove duplicates, normalize names, compare versions.
  *Go: string parsing, slices and maps, `sort`, writing a version comparer with a lot of edge-case tests ("1.2.3", "2023.10 build 4", "8u391").*
- [ ] **5. Vulnerability and end-of-life data**
  `gapwatch update-data` downloads and caches end-of-life and CISA KEV data, then NVD. Start with a hand-made name-to-product mapping for the ~50 most common apps (matching registry names to NVD product IDs is the hardest problem in the project).
  *Go: `net/http`, decoding JSON streams, file caching, `//go:embed` for shipping the mapping file.*
- [ ] **6. Secrets scanner**
  Walk the user profile in parallel, match known key formats plus an entropy check, and hide values in output.
  *Go: goroutines, channels, worker pools, `sync.WaitGroup`, `regexp`, profiling with `pprof`.*
- [ ] **7. Release**
  HTML report, GitHub Actions CI on a Windows runner, versioned and signed release binaries.
  *Go: `html/template`, `-ldflags` to embed version info, cross-compiling.*

---

## Building from source

**To run:** Windows 10 or 11.
**To build:** Go 1.27.4 or newer, on any OS (Go cross-compiles to Windows).

```bash
git clone https://github.com/Chris-LewisI/gapwatch.git
cd gapwatch

go build ./...          # build everything
go test ./...           # run tests (works on any OS thanks to the fake System)
go vet ./...            # catch common mistakes

# Build the Windows binary (from Windows, macOS or Linux)
GOOS=windows GOARCH=amd64 go build -o gapwatch.exe ./cmd/gapwatch
```

On Windows PowerShell, set the variables first: `$env:GOOS="windows"; $env:GOARCH="amd64"`.

Optional linter: `go install honnef.co/go/tools/cmd/staticcheck@latest`, then `staticcheck ./...`.

---

## Contributing

Contributions are welcome, especially new checks. Each check in the catalog above that isn't built yet is a good first issue.

To add a check:

1. Pick a category folder under `internal/checks/` and an unused ID.
2. Create a type that implements `check.Check`. Use only `sysinfo.System` to read the machine.
3. If it needs data `sysinfo.System` doesn't provide yet, add a method to the interface and to all three implementations (Windows, unsupported, fake).
4. Write a table-driven test with the fake covering safe, unsafe and missing values.
5. Register the check in `internal/check/all.go` and add it to the catalog in this README.

Every finding needs a plain-language `Detail` (why it matters) and a concrete `Remediation` (how to fix it).

See `CONTRIBUTING.md` for code style and PR guidelines.

---

## A note on antivirus warnings

A tool that reads security settings and searches files for passwords can look like malware to antivirus engines, and security tools are sometimes flagged as "HackTool". If Defender flags a `gapwatch` release:

- Build from source and compare, or check the release's published checksum.
- Report it as a false positive through Microsoft's file submission portal.
- Open an issue so we can track it.

`gapwatch` never sends data anywhere. Only `update-data` uses the network, and only to download public vulnerability data.

---

## Responsible use

Only scan machines you own or are authorized to administer. Reports can contain sensitive details about a system (installed software, open ports, file paths where secrets were found), so treat them as confidential.

To report a security issue in `gapwatch` itself, use GitHub's private vulnerability reporting instead of a public issue. See `SECURITY.md`.

---

## Related projects

These projects cover nearby problems and are worth learning from:

- [HardeningKitty](https://github.com/scipag/HardeningKitty) — Windows hardening audit in PowerShell
- [gitleaks](https://github.com/gitleaks/gitleaks) and [trufflehog](https://github.com/trufflesecurity/trufflehog) — secrets scanners written in Go
- [Lynis](https://github.com/CISOfy/lynis) — security auditing for Linux and Unix
- [osquery](https://github.com/osquery/osquery) — query the OS like a database

---

## License

Apache License 2.0. See [LICENSE](LICENSE).

`gapwatch` is an independent project and isn't affiliated with or endorsed by Microsoft. "Microsoft Defender" is a trademark of Microsoft Corporation.
