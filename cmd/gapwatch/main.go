// Command gapwatch is a read-only Windows security auditor.
//
// "package main" tells Go to build this package into a runnable program
// instead of a library. The program starts running at func main below.
package main

// import brings in other packages. Each one is used through its name,
// e.g. fmt.Println. Go refuses to compile if an import is unused.
import (
	"errors" // error handling
	"fmt"    // formatted printing to the console
	"os"     // operating system access: command-line args, exit codes, stderr

	"golang.org/x/sys/windows/registry" // Windows registry access
)

const (
	colorReset  = "\033[0m"
	colorBlue   = "\033[34m"
	colorRed    = "\033[31m"
	colorYellow = "\033[33m"
	colorGreen  = "\033[32m"
)

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "scan":
		runChecks()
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
	scan    run security checks
	list    list available checks`)
}

// runChecks handles the "scan" command: it runs the security checks
// and prints any findings.
func runChecks() {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest`, registry.QUERY_VALUE)
	if err != nil {
		fmt.Fprintln(os.Stderr, "could not open WDigest key:", err)
		os.Exit(1)
	}
	defer k.Close() // runs when this function returns

	v, _, err := k.GetIntegerValue("UseLogonCredential")
	if errors.Is(err, registry.ErrNotExist) {
		printFinding("OK", "WIN-CRED-002", "WDigest plain-text passwords off (value not set)")
		return
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "could not read UseLogonCredential value:", err)
		os.Exit(1)
	}

	// From here on, err is nil, so v holds a real value.
	if v == 1 {
		printFinding("HIGH", "WIN-CRED-002", "WDigest stores plain-text passwords")
		return
	}
	printFinding("OK", "WIN-CRED-002", "WDigest plain-text passwords off (value is not 1)")
}

// listChecks handles the "list" command: it prints every available
// check with its ID and description. Placeholder until Milestone 2.
func listChecks() {
	fmt.Println("list: not implemented yet")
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
