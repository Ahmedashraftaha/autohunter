package scanner

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"sync"

	"autohunter/pkg/utils"
)

type crtEntry struct {
	NameValue string `json:"name_value"`
}

// PhaseSubdomains runs full passive subdomain + multiport discovery
func PhaseSubdomains(domain, outDir string, cfg *utils.Config, log *utils.Logger) {
	log.Phase("PHASE 1: Subdomain + IP Discovery → " + domain)

	rawFile   := outDir + "/raw_subs.txt"
	aliveFile := outDir + "/alive_subs.txt"
	ipsFile   := outDir + "/interesting_ips.txt"
	for _, f := range []string{rawFile, aliveFile, ipsFile} {
		os.WriteFile(f, nil, 0644)
	}

	var mu      sync.Mutex
	var allSubs []string
	var wg      sync.WaitGroup

	// subfinder
	wg.Add(1)
	go func() {
		defer wg.Done()
		if _, err := exec.LookPath("subfinder"); err != nil {
			log.Warn("subfinder not found")
			return
		}
		out, err := exec.Command("subfinder", "-d", domain, "-silent").Output()
		if err != nil {
			log.Warnf("subfinder error: %v", err)
			return
		}
		subs := splitLines(string(out))
		mu.Lock(); allSubs = append(allSubs, subs...); mu.Unlock()
		log.Successf("subfinder: %d subdomains", len(subs))
	}()

	// amass passive
	wg.Add(1)
	go func() {
		defer wg.Done()
		if _, err := exec.LookPath("amass"); err != nil {
			log.Warn("amass not found")
			return
		}
		out, err := exec.Command("amass", "enum", "-passive", "-norecursive", "-noalts",
			"-d", domain).Output()
		if err != nil {
			log.Warnf("amass error: %v", err)
			return
		}
		subs := splitLines(string(out))
		mu.Lock(); allSubs = append(allSubs, subs...); mu.Unlock()
		log.Successf("amass: %d subdomains", len(subs))
	}()

	// crt.sh
	wg.Add(1)
	go func() {
		defer wg.Done()
		client := utils.NewHTTPClient(cfg.Timeout * 2)
		subs := crtshLookup(client, domain, log)
		mu.Lock(); allSubs = append(allSubs, subs...); mu.Unlock()
		log.Successf("crt.sh: %d subdomains", len(subs))
	}()

	// RapidDNS
	wg.Add(1)
	go func() {
		defer wg.Done()
		client := utils.NewHTTPClient(cfg.Timeout)
		u := fmt.Sprintf("https://rapiddns.io/subdomain/%s?full=1", domain)
		resp, err := client.Get(u)
		if err != nil {
			return
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		re := regexp.MustCompile(`<td>([a-zA-Z0-9._-]+\.` + regexp.QuoteMeta(domain) + `)</td>`)
		var subs []string
		for _, m := range re.FindAllStringSubmatch(string(body), -1) {
			subs = append(subs, m[1])
		}
		mu.Lock(); allSubs = append(allSubs, subs...); mu.Unlock()
		log.Successf("rapiddns: %d subdomains", len(subs))
	}()

	// Wayback CDX for subdomains
	wg.Add(1)
	go func() {
		defer wg.Done()
		client := utils.NewHTTPClient(cfg.Timeout * 4)
		u := fmt.Sprintf(
			"https://web.archive.org/cdx/search/cdx?url=*.%s/*&output=text&fl=original&collapse=urlkey&limit=5000",
			domain)
		resp, err := client.Get(u)
		if err != nil {
			return
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		re := regexp.MustCompile(`https?://([a-zA-Z0-9._-]+\.` + regexp.QuoteMeta(domain) + `)`)
		seen := map[string]bool{}
		var subs []string
		for _, m := range re.FindAllStringSubmatch(string(body), -1) {
			if !seen[m[1]] {
				seen[m[1]] = true
				subs = append(subs, m[1])
			}
		}
		mu.Lock(); allSubs = append(allSubs, subs...); mu.Unlock()
		log.Successf("wayback CDX: %d subdomains", len(subs))
	}()

	wg.Wait()

	allSubs = utils.UniqueLines(allSubs)
	utils.WriteLines(rawFile, allSubs)
	log.Successf("Total raw subdomains: %d", len(allSubs))

	probeAlive(allSubs, aliveFile, ipsFile, cfg, log)
}

func crtshLookup(client *http.Client, domain string, log *utils.Logger) []string {
	apiURL := fmt.Sprintf("https://crt.sh/?q=%%%%.%s&output=json", domain)
	var body []byte
	for i := 1; i <= 3; i++ {
		resp, err := client.Get(apiURL)
		if err == nil {
			body, _ = io.ReadAll(resp.Body)
			resp.Body.Close()
			break
		}
		log.Warnf("crt.sh attempt %d failed", i)
	}
	if len(body) == 0 {
		return nil
	}
	var entries []crtEntry
	if err := json.Unmarshal(body, &entries); err != nil {
		return nil
	}
	re := regexp.MustCompile(`^[a-zA-Z0-9._-]+\.[a-zA-Z]{2,}$`)
	seen := map[string]bool{}
	var subs []string
	for _, e := range entries {
		for _, name := range strings.Split(e.NameValue, "\n") {
			name = strings.TrimPrefix(strings.TrimSpace(name), "*.")
			if re.MatchString(name) && strings.HasSuffix(name, domain) && !seen[name] {
				seen[name] = true
				subs = append(subs, name)
			}
		}
	}
	return subs
}

func probeAlive(subs []string, aliveFile, ipsFile string, cfg *utils.Config, log *utils.Logger) {
	if _, err := exec.LookPath("httpx"); err != nil {
		log.Warn("httpx not found — cannot probe alive hosts")
		return
	}
	tmpFile := aliveFile + ".input"
	utils.WriteLines(tmpFile, subs)
	defer os.Remove(tmpFile)

	args := []string{
		"-l", tmpFile, "-silent",
		"-timeout", fmt.Sprintf("%d", cfg.Timeout),
		"-retries", "2",
		"-o", aliveFile,
	}
	for _, port := range cfg.ExtraPorts {
		args = append(args, "-p", port)
	}
	log.Info("Probing alive hosts across all ports...")
	cmd := exec.Command("httpx", args...)
	cmd.Stdout = os.Stdout
	cmd.Run()

	alive, _ := utils.ReadLines(aliveFile)
	log.Successf("Live hosts: %d", len(alive))

	ipRe := regexp.MustCompile(`\b\d{1,3}(\.\d{1,3}){3}\b`)
	seen := map[string]bool{}
	var ips []string
	for _, h := range alive {
		for _, ip := range ipRe.FindAllString(h, -1) {
			if !seen[ip] {
				seen[ip] = true
				ips = append(ips, ip)
			}
		}
	}
	if len(ips) > 0 {
		utils.WriteLines(ipsFile, ips)
		log.Successf("IPs collected: %d", len(ips))
	}
}

// splitLines splits output into clean non-empty lines
func splitLines(s string) []string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out
}
