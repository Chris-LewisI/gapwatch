// Command gapwatch is a read-only Windows security auditor.
//
// "package main" tells Go to build this package into a runnable program
// instead of a library. The program starts running at func main below.
package main

// import brings in other packages. Each one is used through its name,
// e.g. fmt.Println. Go refuses to compile if an import is unused.
import (
	"fmt" // formatted printing to the console
	"os"  // operating system access: command-line args, exit codes, stderr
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
// and prints any findings. Placeholder until Milestone 1.
func runChecks() {
	fmt.Println("scan: not implemented yet")
}

// listChecks handles the "list" command: it prints every available
// check with its ID and description. Placeholder until Milestone 2.
func listChecks() {
	fmt.Println("list: not implemented yet")
}
