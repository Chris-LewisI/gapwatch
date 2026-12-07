// Command gapwatch is a read-only Windows security auditor.
//
// "package main" tells Go to build this package into a runnable program
// instead of a library. The program starts running at func main below.
package main

// import brings in other packages. Each one is used through its name,
// e.g. fmt.Println. Go refuses to compile if an import is unused.
import (
	"errors" // error handling
	"flag"   // command-line flag parsing
	"fmt"    // formatted printing to the console
	"os"     // operating system access: command-line args, exit codes, stderr

	"golang.org/x/sys/windows/registry" // Windows registry access
)

// ANSI escape codes for coloring terminal output.
const (
	colorReset  = "\033[0m"
	colorBlue   = "\033[34m"
	colorRed    = "\033[31m"
	colorYellow = "\033[33m"
	colorGreen  = "\033[32m"
)

// registryRule describes one registry check: where a DWORD value lives,
// which value is safe, and how to report it when it isn't.
// checkRule runs any registryRule, so adding a check means adding a rule,
// not writing new code.
type registryRule struct {
	id              string       // check ID from the README catalog, e.g. "WIN-CRED-002"
	name            string       // neutral description; reads fine next to OK or a severity
	severity        string       // reported when the setting is unsafe
	hive            registry.Key // hive handle for OpenKey, e.g. registry.LOCAL_MACHINE
	hiveName        string       // the same hive as readable text ("HKLM"), for messages only
	path            string       // key path inside the hive, without the hive prefix
	valueName       string       // the DWORD value to read inside the key
	safeValue       uint64       // the one value that is safe; anything else is reported
	missingIsUnsafe bool         // true if a missing value means the risky default is on
}

// rules is every registry check gapwatch runs. It's a slice, not a map,
// because ranging over a slice keeps this order: scan and list print the
// checks in the order they appear here. Add a check by adding an element.
var rules = []registryRule{
	{
		id:              "WIN-CRED-002",
		name:            "WDigest plain-text password caching",
		severity:        "HIGH",
		hive:            registry.LOCAL_MACHINE,
		hiveName:        "HKLM",
		path:            `SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest`,
		valueName:       "UseLogonCredential",
		safeValue:       0,
		missingIsUnsafe: false,
	},
	{
		id:              "WIN-NET-001",
		name:            "LLMNR multicast name resolution",
		severity:        "MEDIUM",
		hive:            registry.LOCAL_MACHINE,
		hiveName:        "HKLM",
		path:            `SOFTWARE\Policies\Microsoft\Windows NT\DNSClient`,
		valueName:       "EnableMulticast",
		safeValue:       0,
		missingIsUnsafe: true,
	},
	{
		id:              "WIN-UAC-001",
		name:            "User Account Control",
		severity:        "HIGH",
		hive:            registry.LOCAL_MACHINE,
		hiveName:        "HKLM",
		path:            `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`,
		valueName:       "EnableLUA",
		safeValue:       1,
		missingIsUnsafe: true,
	},
}

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "scan":
		fs := flag.NewFlagSet("scan", flag.ExitOnError)             // flags for the scan subcommand
		verbose := fs.Bool("verbose", false, "print check details") // name, default, help text
		fs.Parse(os.Args[2:])                                       // fills in the values
		runChecks(*verbose)
	case "list":
		listChecks()
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %q\n", os.Args[1])
		printUsage()
		os.Exit(2)
	}
}

// printUsage shows the available commands.
// It starts with a lowercase letter, so it is unexported:
// only code in this package can call it.
func printUsage() {
	fmt.Fprintln(os.Stderr, `usage: gapwatch <command>

commands:
	scan [--verbose]    run security checks (--verbose adds details)
	list                list available checks`)
}

// runChecks handles the "scan" command: it runs the security checks
// and prints any findings.
func runChecks(verbose bool) {
	for _, r := range rules {
		checkRule(r, verbose)
	}
}

// checkRule reads the value described by rule and prints one result line:
// OK, or a finding at rule.severity. With verbose, it also prints the key
// and the raw value to stderr. A missing key or value is not an error:
// reportMissing decides from rule.missingIsUnsafe whether it is OK or a
// finding. Any other failure to read the key or value (e.g. access
// denied) is an error and stops the program.
func checkRule(rule registryRule, verbose bool) {
	if verbose {
		fmt.Fprintf(os.Stderr, "checking key: %s\\%s\n", rule.hiveName, rule.path)
	}

	k, err := registry.OpenKey(rule.hive, rule.path, registry.QUERY_VALUE)

	// The key doesn't exist (common for policy keys nobody has set).
	// Check this before the general err != nil, or it would never run.
	if errors.Is(err, registry.ErrNotExist) {
		reportMissing(rule, "key not found")
		return
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "could not open key: %s\\%s (%v)\n", rule.hiveName, rule.path, err)
		os.Exit(1)
	}
	defer k.Close() // after the error checks: only an opened key has a handle to close

	v, _, err := k.GetIntegerValue(rule.valueName)

	// Case A: the value doesn't exist. The rule says what that means.
	if errors.Is(err, registry.ErrNotExist) {
		reportMissing(rule, "value not set")
		return
	}

	// Case B: some other read error.
	if err != nil {
		fmt.Fprintf(os.Stderr, "could not read %s value: %s\\%s (%v)\n", rule.valueName, rule.hiveName, rule.path, err)
		os.Exit(1)
	}

	// Case C: the value exists. It's either the safe value or it isn't.
	if verbose {
		fmt.Fprintf(os.Stderr, "%s value: %d\n", rule.valueName, v)
	}
	if v == rule.safeValue {
		printFinding("OK", rule.id, fmt.Sprintf("%s (value %d)", rule.name, v))
		return
	}
	printFinding(rule.severity, rule.id,
		fmt.Sprintf("%s (value %d, expected %d)", rule.name, v, rule.safeValue))
}

// reportMissing prints the result for a rule whose key or value doesn't
// exist: OK if a missing setting is safe, otherwise rule.severity.
// what is the full phrase shown in brackets after the rule's name,
// e.g. "key not found" or "value not set".
func reportMissing(rule registryRule, what string) {
	sev := "OK"
	if rule.missingIsUnsafe {
		sev = rule.severity
	}
	printFinding(sev, rule.id, fmt.Sprintf("%s (%s)", rule.name, what))
}

// listChecks handles the "list" command: it prints one aligned line per
// rule with its ID, severity and name. It reads only the rules table and
// never touches the registry.
func listChecks() {
	for _, r := range rules {
		fmt.Printf("%-14s %-7s %s\n", r.id, r.severity, r.name)
	}
}

// printFinding prints a finding to the console with color-coded severity.
func printFinding(severity, id, title string) {
	color := colorYellow
	switch severity {
	case "HIGH":
		color = colorRed
	case "OK":
		color = colorGreen
	case "INFO":
		color = colorBlue
	}
	fmt.Printf("%s%-6s%s %s %s\n", color, severity, colorReset, id, title)
}
