package report

import (
	"fmt"
	"os"
	"time"

	"autohunter/pkg/utils"
)

// Generate writes the final summary report for a domain
func Generate(domain, outDir string, log *utils.Logger) {
	reportFile := outDir + "/REPORT_" + domain + ".txt"

	checks := []struct {
		label string
		file  string
	}{
		{"Subdomains (raw)", outDir + "/raw_subs.txt"},
		{"Subdomains (alive)", outDir + "/alive_subs.txt"},
		{"Interesting IPs", outDir + "/interesting_ips.txt"},
		{"GitHub Leaks", outDir + "/github_leaks.txt"},
		{".git Exposed", outDir + "/git_exposed.txt"},
		{"Wayback URLs", outDir + "/wayback_urls.txt"},
		{"Param Endpoints", outDir + "/" + domain + "_params.txt"},
		{"403 Bypass", outDir + "/403_bypass.txt"},
		{"Fuzz Hits", outDir + "/fuzz_hits.txt"},
		{"SSTI (→ RCE)", outDir + "/ssti_findings.txt"},
		{"SQL Injection", outDir + "/sqli_findings.txt"},
		{"XSS", outDir + "/xss_findings.txt"},
		{"SSRF / LFI", outDir + "/ssrf_lfi_findings.txt"},
		{"Auth Bypass", outDir + "/auth_bypass.txt"},
		{"IDOR / Priv Esc", outDir + "/idor_findings.txt"},
		{"Web Cache Deception", outDir + "/wcd_findings.txt"},
		{"Host Header Injection", outDir + "/host_header.txt"},
		{"CORS Misconfiguration", outDir + "/cors_findings.txt"},
		{"Open Redirect", outDir + "/open_redirect.txt"},
		{"Sensitive Paths", outDir + "/sensitive_paths.txt"},
		{"Subdomain Takeover", outDir + "/takeover.txt"},
		{"Nuclei Findings", outDir + "/nuclei.txt"},
	}

	var lines []string
	sep := "================================================================="
	lines = append(lines, sep)
	lines = append(lines, "  AutoHunter v4.0 — Orwa Atyat Methodology")
	lines = append(lines, fmt.Sprintf("  Target : %s", domain))
	lines = append(lines, fmt.Sprintf("  Date   : %s", time.Now().Format("2006-01-02 15:04:05")))
	lines = append(lines, sep)
	lines = append(lines, "")
	lines = append(lines, fmt.Sprintf("  %-34s %s", "Check", "Findings"))
	lines = append(lines, fmt.Sprintf("  %-34s %s", "─────", "────────"))

	totalFindings := 0
	for _, c := range checks {
		count := countLines(c.file)
		totalFindings += count
		lines = append(lines, fmt.Sprintf("  %-34s %d", c.label, count))
	}

	lines = append(lines, "")
	lines = append(lines, fmt.Sprintf("  %-34s %d", "TOTAL FINDINGS", totalFindings))
	lines = append(lines, "")
	lines = append(lines, fmt.Sprintf("  Output → %s/", outDir))
	lines = append(lines, sep)

	// Write to file
	f, err := os.Create(reportFile)
	if err != nil {
		log.Errorf("Cannot write report: %v", err)
		return
	}
	defer f.Close()

	for _, l := range lines {
		fmt.Fprintln(f, l)
		fmt.Println(l) // also print to terminal
	}
	log.Successf("Report saved → %s", reportFile)
}

func countLines(path string) int {
	lines, err := utils.ReadLines(path)
	if err != nil {
		return 0
	}
	return len(lines)
}
