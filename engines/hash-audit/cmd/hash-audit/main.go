package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/Artemisee77/ctfkit/engines/hash-audit/internal/analyzer"
)

const version = "0.1.0"

func main() {
	if len(os.Args) < 3 {
		printUsage()
		os.Exit(2)
	}

	mode := os.Args[1]
	target := os.Args[2]

	var samples []string
	switch mode {
	case "string":
		samples = []string{target}
	case "file":
		lines, err := readHashFile(target)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
		samples = lines
	default:
		printUsage()
		os.Exit(2)
	}

	report := analyzer.BuildReport(version, samples)
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(report); err != nil {
		fmt.Fprintf(os.Stderr, "encode error: %v\n", err)
		os.Exit(1)
	}
}

func readHashFile(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open %q: %w", path, err)
	}
	defer f.Close()

	var lines []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		lines = append(lines, line)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return lines, nil
}

func printUsage() {
	fmt.Fprintf(os.Stderr, `hash-audit v%s — ctfkit Hash Identifier & OWASP Storage Policy Auditor

Usage:
  hash-audit string <hash_string>
  hash-audit file <path_to_hashes.txt>
`, version)
}
