package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"github.com/Artemisee77/ctfkit/engines/stego-kit/internal/stego"
)

const version = "0.1.0"

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(2)
	}

	sub := os.Args[1]
	args := os.Args[2:]
	if sub != "scan" {
		printUsage()
		os.Exit(2)
	}

	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	extract := fs.Bool("extract", false, "extract trailing data and carved embedded files")
	outDir := fs.String("out-dir", "", "custom directory for carved files")
	pattern := fs.String("pattern", "", "custom regex pattern for flag highlighting")

	if err := fs.Parse(args); err != nil || fs.NArg() < 1 {
		printUsage()
		os.Exit(2)
	}

	rep, err := stego.ScanFile(version, fs.Arg(0), stego.Options{
		Extract:     *extract,
		OutDir:      *outDir,
		FlagPattern: *pattern,
	})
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
	fmt.Fprintf(os.Stderr, `stego-kit v%s — ctfkit Steganography & File Carving Engine

Usage:
  stego-kit scan [--extract] [--out-dir path] [--pattern regex] <file>
`, version)
}
