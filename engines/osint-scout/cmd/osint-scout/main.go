package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Artemisee77/ctfkit/engines/osint-scout/internal/collector"
	"github.com/Artemisee77/ctfkit/engines/osint-scout/internal/config"
	"github.com/Artemisee77/ctfkit/engines/osint-scout/internal/model"
	"github.com/Artemisee77/ctfkit/engines/osint-scout/internal/pivot"
)

const version = "0.1.0"

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(2)
	}

	subcmd := os.Args[1]
	args := os.Args[2:]

	var err error
	switch subcmd {
	case "username":
		err = runUsername(args)
	case "domain":
		err = runDomain(args)
	case "meta":
		err = runMetadata(args)
	case "sites":
		err = runSites(args)
	case "-h", "--help", "help":
		printUsage()
		return
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand: %s\n", subcmd)
		printUsage()
		os.Exit(2)
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Fprintf(os.Stderr, `osint-scout v%s — ctfkit OSINT engine (public & passive-only)

Usage:
  osint-scout username [--sites path] [--workers 8] [--timeout 8s] [--category all] <handle>
  osint-scout domain [--timeout 10s] [--no-subdomains] <domain>
  osint-scout meta [--recursive] <file-or-dir>
  osint-scout sites [--sites path] [--category all]
`, version)
}

func defaultSitesPath() string {
	candidates := []string{
		filepath.Join("templates", "osint", "sites.yaml"),
		filepath.Join("..", "..", "templates", "osint", "sites.yaml"),
	}
	if exe, err := os.Executable(); err == nil {
		exeDir := filepath.Dir(exe)
		candidates = append(candidates,
			filepath.Join(exeDir, "..", "templates", "osint", "sites.yaml"),
		)
	}
	for _, c := range candidates {
		if _, err := os.Stat(c); err == nil {
			return c
		}
	}
	return filepath.Join("templates", "osint", "sites.yaml")
}

func runUsername(args []string) error {
	fs := flag.NewFlagSet("username", flag.ContinueOnError)
	sitesPath := fs.String("sites", defaultSitesPath(), "path to sites.yaml")
	workers := fs.Int("workers", 8, "number of concurrent workers")
	timeout := fs.Duration("timeout", 8*time.Second, "per-request timeout")
	category := fs.String("category", "all", "filter platform category (all, developer, social, forum, media, gaming, package)")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return fmt.Errorf("username argument is required")
	}
	username := strings.TrimSpace(fs.Arg(0))
	if username == "" {
		return fmt.Errorf("username cannot be empty")
	}

	cfg, err := config.LoadSites(*sitesPath)
	if err != nil {
		return err
	}
	sites := cfg.FilterByCategory(*category)

	start := time.Now().UTC()
	col := collector.NewUsernameCollector(*workers, *timeout)
	findings := col.Scan(context.Background(), username, sites)
	pivots, edges := pivot.Extract(username, findings)

	escaped := url.PathEscape(username)
	manualLinks := make([]model.ManualPivotLink, 0, len(cfg.ManualPivotSites))
	for _, ms := range cfg.ManualPivotSites {
		manualLinks = append(manualLinks, model.ManualPivotLink{
			Name:     ms.Name,
			Category: ms.Category,
			URL:      strings.ReplaceAll(ms.URL, "{username}", escaped),
		})
	}

	report := model.ScanReport{
		Tool:        "osint-scout",
		Version:     version,
		Mode:        "username",
		Seed:        username,
		StartedAt:   start,
		DurationMs:  time.Since(start).Milliseconds(),
		Findings:    findings,
		Pivots:      pivots,
		Edges:       edges,
		ManualLinks: manualLinks,
	}

	return writeJSON(report)
}

func runDomain(args []string) error {
	fs := flag.NewFlagSet("domain", flag.ContinueOnError)
	timeout := fs.Duration("timeout", 10*time.Second, "per-check timeout")
	noSubdomains := fs.Bool("no-subdomains", false, "skip crt.sh passive subdomain lookup")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return fmt.Errorf("domain argument is required")
	}

	start := time.Now().UTC()
	col := collector.NewDomainCollector(*timeout, !*noSubdomains)
	domain, findings, err := col.Scan(context.Background(), fs.Arg(0))
	if err != nil {
		return err
	}
	pivots, edges := pivot.Extract(domain, findings)

	report := model.ScanReport{
		Tool:       "osint-scout",
		Version:    version,
		Mode:       "domain",
		Seed:       domain,
		StartedAt:  start,
		DurationMs: time.Since(start).Milliseconds(),
		Findings:   findings,
		Pivots:     pivots,
		Edges:      edges,
	}

	return writeJSON(report)
}

func runMetadata(args []string) error {
	fs := flag.NewFlagSet("meta", flag.ContinueOnError)
	recursive := fs.Bool("recursive", false, "recursively scan directories")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return fmt.Errorf("file or directory path is required")
	}
	target := fs.Arg(0)

	start := time.Now().UTC()
	findings, errs := collector.CollectMetadata(target, *recursive)
	pivots, edges := pivot.Extract(filepath.Base(target), findings)

	report := model.ScanReport{
		Tool:       "osint-scout",
		Version:    version,
		Mode:       "metadata",
		Seed:       target,
		StartedAt:  start,
		DurationMs: time.Since(start).Milliseconds(),
		Findings:   findings,
		Pivots:     pivots,
		Edges:      edges,
		Errors:     errs,
	}

	return writeJSON(report)
}

func runSites(args []string) error {
	fs := flag.NewFlagSet("sites", flag.ContinueOnError)
	sitesPath := fs.String("sites", defaultSitesPath(), "path to sites.yaml")
	category := fs.String("category", "all", "filter platform category")

	if err := fs.Parse(args); err != nil {
		return err
	}

	cfg, err := config.LoadSites(*sitesPath)
	if err != nil {
		return err
	}
	sites := cfg.FilterByCategory(*category)

	payload := map[string]any{
		"sites_path":         *sitesPath,
		"count":              len(sites),
		"sites":              sites,
		"manual_pivot_sites": cfg.ManualPivotSites,
	}
	return writeJSON(payload)
}

func writeJSON(v any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}
