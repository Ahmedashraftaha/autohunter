package main

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"

	"autohunter/pkg/report"
	"autohunter/pkg/scanner"
	"autohunter/pkg/utils"
)

var cfg = utils.DefaultConfig()

var rootCmd = &cobra.Command{
	Use:   "autohunter <domain>",
	Short: "AutoHunter v4.0 — Bug Bounty Recon Tool (Orwa Atyat Methodology)",
	Long: `
╔══════════════════════════════════════════════════════════════╗
║          AutoHunter v4.0 — Bug Bounty Recon Tool            ║
║          Based on Orwa Atyat's Methodology                  ║
╠══════════════════════════════════════════════════════════════╣
║  Phases:                                                     ║
║   1.  Subdomain Discovery (subfinder+amass+crt.sh+rapiddns) ║
║   2.  GitHub Recon (leaked secrets + .git exposure)         ║
║   3.  Wayback / GAU URL Harvest                             ║
║   4.  403 Bypass (path + header techniques)                 ║
║   5.  Directory Fuzzing (ffuf + Robbie wordlist)            ║
║   6.  SSTI Detection (Jinja2/FreeMarker/ERB/Twig)          ║
║   7.  SQL Injection (error-based + time-based blind)        ║
║   8.  XSS Detection (dalfox or manual probes)               ║
║   9.  SSRF / LFI Detection                                  ║
║  10.  Authentication Bypass                                  ║
║  11.  IDOR / Privilege Escalation                           ║
║  12.  Web Cache Deception                                   ║
║  13.  Host Header Injection                                 ║
║  14.  CORS Misconfiguration                                 ║
║  15.  Open Redirect                                         ║
║  16.  Sensitive Path Exposure                               ║
║  17.  Subdomain Takeover                                    ║
║  18.  Nuclei Scan                                           ║
║  19.  Summary Report                                        ║
╚══════════════════════════════════════════════════════════════╝

  Secrets config: echo 'GITHUB_TOKEN="..."' >> ~/.autohunter_config
                  echo 'INTERACTSH_URL="..."' >> ~/.autohunter_config
                  chmod 600 ~/.autohunter_config
`,
	Args: cobra.MaximumNArgs(1),
	RunE: run,
}

func init() {
	f := rootCmd.Flags()
	f.StringVarP(&cfg.Wordlist,      "wordlist",    "w", cfg.Wordlist,    "Primary wordlist path")
	f.StringVarP(&cfg.RobbieList,    "robbie",      "r", cfg.RobbieList,  "Robbie wordlist (preferred if exists)")
	f.StringVarP(&cfg.GithubToken,   "github",      "g", "",              "GitHub personal access token")
	f.StringVarP(&cfg.InteractshURL, "interactsh",  "i", "",              "Interactsh / Burp Collaborator URL (OOB)")
	f.StringVarP(&cfg.OutputDir,     "output",      "o", cfg.OutputDir,   "Output directory")
	f.StringVarP(&cfg.TargetsFile,   "targets",     "T", "",              "File containing list of domains")
	f.IntVarP   (&cfg.Threads,       "threads",     "t", cfg.Threads,     "Concurrent goroutines per phase")
	f.Float64VarP(&cfg.Delay,        "delay",       "p", cfg.Delay,       "Delay between requests (seconds)")
	f.IntVarP   (&cfg.Timeout,       "timeout",     "x", cfg.Timeout,     "HTTP timeout per request (seconds)")
	f.IntVarP   (&cfg.Depth,         "depth",       "d", cfg.Depth,       "Crawl depth")
	f.BoolVarP  (&cfg.SkipCrawl,     "skip-crawl",  "s", false,           "Skip katana crawl phase")
}

func run(cmd *cobra.Command, args []string) error {
	// Load secrets from config file (never hardcode)
	cfg.LoadConfigFile()

	// CLI flags override config file
	if ghFlag, _ := cmd.Flags().GetString("github"); ghFlag != "" {
		cfg.GithubToken = ghFlag
	}
	if iFlag, _ := cmd.Flags().GetString("interactsh"); iFlag != "" {
		cfg.InteractshURL = iFlag
	}

	// Set domain from positional arg
	if len(args) > 0 {
		cfg.Domain = args[0]
	}

	// Load targets
	targets, err := cfg.LoadTargets()
	if err != nil {
		return fmt.Errorf("no target: use autohunter <domain> or -T targets.txt")
	}

	// Create output root
	if err := os.MkdirAll(cfg.OutputDir, 0755); err != nil {
		return fmt.Errorf("cannot create output dir: %w", err)
	}

	// Init logger
	log, err := utils.NewLogger(filepath.Join(cfg.OutputDir, "autohunter.log"))
	if err != nil {
		return fmt.Errorf("cannot open log file: %w", err)
	}
	defer log.Close()

	log.Banner()
	log.Phase("AutoHunter v4.0 — Orwa Atyat Methodology")
	log.Infof("Output directory: %s", cfg.OutputDir)
	if cfg.GithubToken != "" {
		log.Success("GitHub token: loaded")
	} else {
		log.Warn("GitHub token: not set (add to ~/.autohunter_config)")
	}
	if cfg.InteractshURL != "" {
		log.Successf("Interactsh: %s", cfg.InteractshURL)
	} else {
		log.Warn("Interactsh URL: not set — OOB detection disabled")
	}
	log.Successf("Wordlist: %s (%s)", cfg.ActiveWordlist(), wordlistInfo(cfg.ActiveWordlist()))
	log.Banner()

	// Run all phases for each target
	for _, domain := range targets {
		if domain == "" {
			continue
		}

		outDir := filepath.Join(cfg.OutputDir, domain)
		if err := os.MkdirAll(outDir, 0755); err != nil {
			log.Errorf("Cannot create dir for %s: %v", domain, err)
			continue
		}

		log.Banner()
		log.Infof("TARGET: %s", domain)
		log.Banner()

		scanner.PhaseSubdomains(domain, outDir, cfg, log)
		scanner.PhaseGithub(domain, outDir, cfg, log)
		scanner.PhaseWayback(domain, outDir, cfg, log)
		scanner.Phase403Bypass(outDir, cfg, log)
		scanner.PhaseFuzz(outDir, cfg, log)
		scanner.PhaseSSTI(domain, outDir, cfg, log)
		scanner.PhaseSQLi(domain, outDir, cfg, log)
		scanner.PhaseXSS(domain, outDir, cfg, log)
		scanner.PhaseSSRFLFI(domain, outDir, cfg, log)
		scanner.PhaseAuthBypass(outDir, cfg, log)
		scanner.PhaseIDOR(domain, outDir, cfg, log)
		scanner.PhaseWCD(outDir, cfg, log)
		scanner.PhaseHostHeader(outDir, cfg, log)
		scanner.PhaseCORS(outDir, cfg, log)
		scanner.PhaseOpenRedirect(domain, outDir, cfg, log)
		scanner.PhaseSensitivePaths(outDir, cfg, log)
		scanner.PhaseTakeover(outDir, cfg, log)
		scanner.PhaseNuclei(outDir, cfg, log)
		report.Generate(domain, outDir, log)
	}

	log.Banner()
	log.Successf("ALL SCANS COMPLETE → %s/", cfg.OutputDir)
	log.Banner()
	return nil
}

func wordlistInfo(path string) string {
	lines, err := utils.ReadLines(path)
	if err != nil {
		return "not found"
	}
	return fmt.Sprintf("%d lines", len(lines))
}

func main() {
	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
