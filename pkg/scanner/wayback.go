package scanner

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"

	"autohunter/pkg/utils"
)

// PhaseWayback harvests URLs from Wayback Machine + gau + waybackurls
func PhaseWayback(domain, outDir string, cfg *utils.Config, log *utils.Logger) {
	log.Phase("PHASE 3: Wayback / GAU URL Harvest → " + domain)

	urlsOut := outDir + "/wayback_urls.txt"
	paramsOut := outDir + "/" + domain + "_params.txt"
	os.WriteFile(urlsOut, nil, 0644)
	os.WriteFile(paramsOut, nil, 0644)

	// waybackurls
	if _, err := exec.LookPath("waybackurls"); err == nil {
		out, err := exec.Command("waybackurls", domain).Output()
		if err == nil {
			utils.WriteLines(urlsOut, parseLines(string(out)))
			log.Successf("waybackurls: %d URLs", len(parseLines(string(out))))
		}
	} else {
		log.Warn("waybackurls not found — skipping")
	}

	// gau
	if _, err := exec.LookPath("gau"); err == nil {
		out, err := exec.Command("gau", domain).Output()
		if err == nil {
			utils.WriteLines(urlsOut, parseLines(string(out)))
			log.Successf("gau: %d URLs", len(parseLines(string(out))))
		}
	} else {
		log.Warn("gau not found — skipping")
	}

	// Direct Wayback CDX API (no tool needed)
	log.Info("Querying Wayback CDX API directly...")
	client := utils.NewHTTPClient(cfg.Timeout * 4)
	cdxURL := fmt.Sprintf(
		"https://web.archive.org/cdx/search/cdx?url=*.%s/*&output=text&fl=original&collapse=urlkey&limit=10000",
		domain)
	resp, err := client.Get(cdxURL)
	if err == nil {
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		lines := parseLines(string(body))
		utils.WriteLines(urlsOut, lines)
		log.Successf("CDX API: %d URLs", len(lines))
	}

	// Deduplicate
	all, _ := utils.ReadLines(urlsOut)
	all = utils.UniqueLines(all)
	os.WriteFile(urlsOut, []byte(strings.Join(all, "\n")+"\n"), 0644)
	log.Successf("Total unique wayback URLs: %d → %s", len(all), urlsOut)

	// Extract parameterised endpoints
	extractParams(all, paramsOut, log)
}

// extractParams pulls out URLs with query params, normalised to param name only
func extractParams(urls []string, paramsOut string, log *utils.Logger) {
	skipExts := []string{".jpg", ".jpeg", ".gif", ".png", ".css", ".js",
		".woff", ".woff2", ".svg", ".pdf", ".ico", ".ttf", ".eot"}
	seen := map[string]bool{}
	var params []string

	for _, u := range urls {
		if !strings.Contains(u, "?") {
			continue
		}
		skip := false
		for _, ext := range skipExts {
			if strings.Contains(strings.ToLower(u), ext) {
				skip = true
				break
			}
		}
		if skip {
			continue
		}
		// Normalise: keep everything up to and including the param name
		parts := strings.SplitN(u, "=", 2)
		key := parts[0] + "="
		if !seen[key] {
			seen[key] = true
			params = append(params, key)
		}
	}

	utils.WriteLines(paramsOut, params)
	log.Successf("Param endpoints: %d → %s", len(params), paramsOut)
}
