package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"github.com/Artemisee77/ctfkit/engines/file-fix/internal/repair"
)

const version = "0.1.0"

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(2)
	}

	sub := os.Args[1]
	args := os.Args[2:]

	switch sub {
	case "inspect":
		if len(args) < 1 {
			printUsage()
			os.Exit(2)
		}
		emitReport(args[0], "", false)
	case "repair":
		fs := flag.NewFlagSet("repair", flag.ContinueOnError)
		outPath := fs.String("out", "", "custom output file path")
		if err := fs.Parse(args); err != nil || fs.NArg() < 1 {
			printUsage()
			os.Exit(2)
		}
		emitReport(fs.Arg(0), *outPath, true)
	default:
		printUsage()
		os.Exit(2)
	}
}

func emitReport(inPath, outPath string, doRepair bool) {
	rep, err := repair.ProcessFile(version, inPath, outPath, doRepair)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(rep); err != nil {
		fmt.Fprintf(os.Stderr, "encode error: %v\n", err)
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Fprintf(os.Stderr, `file-fix v%s — ctfkit Corrupted Binary & Media Header Repair Engine

Usage:
  file-fix inspect <file_path>
  file-fix repair [--out <fixed_path>] <file_path>
`, version)
}
