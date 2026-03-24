package scanner

import (
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"

	"autohunter/pkg/utils"
)

// ═══════════════════════════════════════════════
// PHASE 12 — Web Cache Deception
// ═══════════════════════════════════════════════
func PhaseWCD(outDir string, cfg *utils.Config, log *utils.Logger) {
	log.Phase("PHASE 12: Web Cache Deception...")
	out := outDir + "/wcd_findings.txt"
	os.WriteFile(out, nil, 0644)

	alive, _ := utils.ReadLines(outDir + "/alive_subs.txt")
	if len(alive) == 0 {
		log.Warn("No alive hosts — skipping WCD")
		return
	}

	wcdPaths := []string{
		"profile.css", "account.css", "dashboard.js",
		"settings.css", "api/v1/me.css", "api/v2/user.css",
		"api/user/profile.css", "me.css", "user.js",
		"whoami.css", "api/me.gif", "api/account.jpg",
		"api/v1/user.png", "account/settings.js",
	}

	// All CDN / proxy cache HIT headers
	hitHeaders := []struct{ name, want string }{
		{"X-Cache", "hit"},
		{"CF-Cache-Status", "hit"},
		{"X-Varnish-Cache", "hit"},
		{"X-Proxy-Cache", "hit"},
		{"X-Fastly-Cache", "hit"},
		{"X-Cache-Status", "hit"},
	}

	client := utils.NewHTTPClient(cfg.Timeout)
	sem := make(chan struct{}, cfg.Threads)
	var wg sync.WaitGroup

	for _, base := range alive {
		for _, wcdPath := range wcdPaths {
			wg.Add(1)
			go func(b, path string) {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()

				b = strings.TrimRight(b, "/")
				u := b + "/" + path

				// Request 1 — populate cache
				utils.Probe(client, "GET", u, cfg.UserAgent,
					map[string]string{"Cache-Control": "no-cache"}, "")

				// Request 2 — verify cache served it
				r2, err := utils.Probe(client, "GET", u, cfg.UserAgent, nil, "")
				if err != nil {
					return
				}

				var found []string
				for _, h := range hitHeaders {
					val := strings.ToLower(r2.Headers.Get(h.name))
					if val != "" && strings.Contains(val, h.want) {
						found = append(found, fmt.Sprintf("%s: %s", h.name, val))
					}
				}
				// Age > 0 = cached response
				if age, err := strconv.Atoi(strings.TrimSpace(r2.Headers.Get("Age"))); err == nil && age > 0 {
					found = append(found, fmt.Sprintf("Age: %d", age))
				}

				if len(found) > 0 {
					line := fmt.Sprintf("[WCD] %s | %s", u, strings.Join(found, " | "))
					log.Finding(line)
					utils.WriteLines(out, []string{line})
				}
			}(base, wcdPath)
		}
	}
	wg.Wait()
	hits, _ := utils.ReadLines(out)
	log.Successf("WCD findings: %d → %s", len(hits), out)
}

// ═══════════════════════════════════════════════
// PHASE 13 — Host Header Injection
// ═══════════════════════════════════════════════
func PhaseHostHeader(outDir string, cfg *utils.Config, log *utils.Logger) {
	log.Phase("PHASE 13: Host Header Injection...")
	out := outDir + "/host_header.txt"
	os.WriteFile(out, nil, 0644)

	alive, _ := utils.ReadLines(outDir + "/alive_subs.txt")
	if len(alive) == 0 {
		log.Warn("No alive hosts — skipping")
		return
	}

	canary := cfg.InteractshURL
	if canary == "" {
		log.Warn("No interactsh URL — host header OOB disabled")
		canary = "attacker.example.com"
	}

	injectHeaders := []string{
		"X-Forwarded-Host",
		"X-Host",
		"X-Forwarded-Server",
		"X-HTTP-Host-Override",
		"X-Original-Host",
		"Forwarded",
	}

	client := utils.NewHTTPClient(cfg.Timeout)
	sem := make(chan struct{}, cfg.Threads)
	var wg sync.WaitGroup

	for _, base := range alive {
		for _, hdr := range injectHeaders {
			wg.Add(1)
			go func(b, h string) {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()

				b = strings.TrimRight(b, "/")
				val := canary
				if h == "Forwarded" {
					val = "host=" + canary
				}
				r, err := utils.Probe(client, "GET", b+"/", cfg.UserAgent,
					map[string]string{h: val}, "")
				if err != nil {
					return
				}
				if strings.Contains(r.Body, canary) ||
					strings.Contains(r.Headers.Get("Location"), canary) {
					line := fmt.Sprintf("[HOST-HDR] %s | %s: %s → reflected", b, h, canary)
					log.Finding(line)
					utils.WriteLines(out, []string{line})
				}
			}(base, hdr)
		}
	}
	wg.Wait()
	hits, _ := utils.ReadLines(out)
	log.Successf("Host header findings: %d → %s", len(hits), out)
}

// ═══════════════════════════════════════════════
// PHASE 14 — CORS Misconfiguration
// ═══════════════════════════════════════════════
func PhaseCORS(outDir string, cfg *utils.Config, log *utils.Logger) {
	log.Phase("PHASE 14: CORS Misconfiguration...")
	out := outDir + "/cors_findings.txt"
	os.WriteFile(out, nil, 0644)

	alive, _ := utils.ReadLines(outDir + "/alive_subs.txt")
	if len(alive) == 0 {
		log.Warn("No alive hosts — skipping CORS")
		return
	}

	origins := []string{"https://evil.com", "null", "https://attacker.example.com"}
	client := utils.NewHTTPClient(cfg.Timeout)
	sem := make(chan struct{}, cfg.Threads)
	var wg sync.WaitGroup

	for _, base := range alive {
		for _, origin := range origins {
			wg.Add(1)
			go func(b, o string) {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()

				b = strings.TrimRight(b, "/")
				r, err := utils.Probe(client, "GET", b+"/", cfg.UserAgent,
					map[string]string{"Origin": o}, "")
				if err != nil {
					return
				}
				acao := r.Headers.Get("Access-Control-Allow-Origin")
				acac := strings.ToLower(r.Headers.Get("Access-Control-Allow-Credentials"))

				if acao == "" {
					return
				}
				var line string
				switch {
				case (acao == o || acao == "*") && acac == "true":
					line = fmt.Sprintf("[CORS-CRITICAL] %s | ACAO:%s ACAC:true Origin:%s", b, acao, o)
					log.Finding(line)
				case acao == o && o != "*":
					line = fmt.Sprintf("[CORS-MEDIUM] %s | reflects origin:%s", b, o)
				case o == "null" && acao == "null":
					line = fmt.Sprintf("[CORS-LOW] %s | null origin accepted", b)
				}
				if line != "" {
					utils.WriteLines(out, []string{line})
				}
			}(base, origin)
		}
	}
	wg.Wait()
	hits, _ := utils.ReadLines(out)
	log.Successf("CORS findings: %d → %s", len(hits), out)
}

// ═══════════════════════════════════════════════
// PHASE 15 — Open Redirect
// ═══════════════════════════════════════════════
func PhaseOpenRedirect(domain, outDir string, cfg *utils.Config, log *utils.Logger) {
	log.Phase("PHASE 15: Open Redirect...")
	out := outDir + "/open_redirect.txt"
	os.WriteFile(out, nil, 0644)

	params, _ := utils.ReadLines(outDir + "/" + domain + "_params.txt")
	if len(params) == 0 {
		log.Warn("No param endpoints — skipping open redirect")
		return
	}

	canary := "https://evil.com"
	redirectParams := []string{
		"url", "redirect", "next", "return", "returnUrl",
		"redirect_uri", "redirectUrl", "goto", "dest",
		"redir", "target", "out", "callback", "continue",
		"forward", "to", "go", "r", "u", "page", "logoutUrl",
	}

	client := utils.NewHTTPClient(cfg.Timeout)
	sem := make(chan struct{}, cfg.Threads)
	var wg sync.WaitGroup

	for _, param := range params {
		for _, rp := range redirectParams {
			if !strings.Contains(strings.ToLower(param), rp+"=") {
				continue
			}
			wg.Add(1)
			go func(endpoint, rparam string) {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()

				testURL := endpoint + url.QueryEscape(canary)
				r, err := utils.Probe(client, "GET", testURL, cfg.UserAgent, nil, "")
				if err != nil {
					return
				}
				loc := r.Headers.Get("Location")
				if strings.Contains(loc, "evil.com") {
					line := fmt.Sprintf("[OPEN-REDIRECT] %s | Location:%s", testURL, loc)
					log.Finding(line)
					utils.WriteLines(out, []string{line})
				}
			}(param, rp)
		}
	}
	wg.Wait()
	hits, _ := utils.ReadLines(out)
	log.Successf("Open redirect findings: %d → %s", len(hits), out)
}

// ═══════════════════════════════════════════════
// PHASE 16 — Sensitive Path Exposure
// ═══════════════════════════════════════════════
func PhaseSensitivePaths(outDir string, cfg *utils.Config, log *utils.Logger) {
	log.Phase("PHASE 16: Sensitive Path Exposure...")
	out := outDir + "/sensitive_paths.txt"
	os.WriteFile(out, nil, 0644)

	alive, _ := utils.ReadLines(outDir + "/alive_subs.txt")
	if len(alive) == 0 {
		log.Warn("No alive hosts — skipping")
		return
	}

	paths := []string{
		".git/HEAD", ".git/config", ".svn/entries",
		".env", ".env.local", ".env.production", ".env.backup",
		"config.yaml", "config.yml", "config.json", "secrets.json",
		"application.properties", "application.yml",
		"backup.zip", "backup.tar.gz", "backup.sql", "dump.sql", "db.sql",
		"phpinfo.php", "info.php", "debug.php",
		"actuator", "actuator/env", "actuator/heapdump",
		"actuator/mappings", "actuator/beans",
		"actuator/threaddump", "actuator/logfile",
		"actuator/configprops", "actuator/httptrace",
		"storage/logs/laravel.log",
		"package.json", "package-lock.json", "yarn.lock", ".npmrc",
		"Dockerfile", "docker-compose.yml", ".travis.yml", ".gitlab-ci.yml",
		"aws-exports.js", "google-services.json", ".aws/credentials",
		"swagger.json", "swagger.yaml", "openapi.json", "openapi.yaml",
		"api-docs", "v1/api-docs", "v2/api-docs", "v3/api-docs",
		"graphql", "graphiql", "__graphql", "api/graphql", "playground",
		"server-status", "nginx_status",
		"elmah.axd", "trace.axd", "web.config", "appsettings.json",
		"wp-config.php", "wp-config.php.bak",
		"adminer.php", "phpmyadmin",
		".htpasswd", ".htaccess",
		"crossdomain.xml", ".well-known/security.txt",
		"Jenkinsfile", ".circleci/config.yml",
	}

	client := utils.NewHTTPClient(cfg.Timeout)
	sem := make(chan struct{}, cfg.Threads)
	var wg sync.WaitGroup

	for _, base := range alive {
		for _, path := range paths {
			wg.Add(1)
			go func(b, p string) {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()

				b = strings.TrimRight(b, "/")
				u := b + "/" + p
				r, err := utils.Probe(client, "GET", u, cfg.UserAgent, nil, "")
				if err != nil || r.BodySize < 10 {
					return
				}
				if r.StatusCode == 200 || r.StatusCode == 206 ||
					r.StatusCode == 301 || r.StatusCode == 302 {
					line := fmt.Sprintf("[%d] [%dB] %s", r.StatusCode, r.BodySize, u)
					log.Finding(line)
					utils.WriteLines(out, []string{line})
				}
			}(base, path)
		}
	}
	wg.Wait()
	hits, _ := utils.ReadLines(out)
	log.Successf("Sensitive path findings: %d → %s", len(hits), out)
}

// ═══════════════════════════════════════════════
// PHASE 17 — Subdomain Takeover
// ═══════════════════════════════════════════════
func PhaseTakeover(outDir string, cfg *utils.Config, log *utils.Logger) {
	log.Phase("PHASE 17: Subdomain Takeover...")
	out := outDir + "/takeover.txt"
	raw := outDir + "/raw_subs.txt"
	os.WriteFile(out, nil, 0644)

	if _, err := exec.LookPath("subzy"); err == nil {
		log.Info("Running subzy...")
		exec.Command("subzy", "run", "--targets", raw,
			"--timeout", strconv.Itoa(cfg.Timeout),
			"--output", out).Run()
	} else if _, err := exec.LookPath("dig"); err == nil {
		log.Warn("subzy not found — manual CNAME check via dig")
		subs, _ := utils.ReadLines(raw)
		deadSvcs := []string{
			"github.io", "s3.amazonaws.com", "heroku", "netlify",
			"ghost.io", "surge.sh", "readme.io", "gitbook.io",
			"freshdesk.com", "zendesk.com", "myshopify.com",
			"webflow.io", "tumblr.com", "fastly.net", "fly.dev",
		}
		client := utils.NewHTTPClient(5)
		sem := make(chan struct{}, cfg.Threads)
		var wg sync.WaitGroup

		for _, sub := range subs {
			wg.Add(1)
			go func(s string) {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()

				o, err := exec.Command("dig", "+short", "CNAME", s).Output()
				if err != nil || len(o) == 0 {
					return
				}
				cname := strings.TrimSpace(string(o))
				for _, svc := range deadSvcs {
					if strings.Contains(strings.ToLower(cname), svc) {
						r, err := utils.Probe(client, "GET", "https://"+s, cfg.UserAgent, nil, "")
						if err != nil || r.StatusCode == 404 {
							line := fmt.Sprintf("[TAKEOVER?] %s → CNAME:%s HTTP:%d", s, cname, r.StatusCode)
							log.Finding(line)
							utils.WriteLines(out, []string{line})
						}
						return
					}
				}
			}(sub)
		}
		wg.Wait()
	} else {
		log.Warn("subzy and dig not found — skipping takeover")
	}

	hits, _ := utils.ReadLines(out)
	log.Successf("Takeover candidates: %d → %s", len(hits), out)
}

// ═══════════════════════════════════════════════
// PHASE 18 — Nuclei
// ═══════════════════════════════════════════════
func PhaseNuclei(outDir string, cfg *utils.Config, log *utils.Logger) {
	log.Phase("PHASE 18: Nuclei Scan...")
	out := outDir + "/nuclei.txt"
	os.WriteFile(out, nil, 0644)

	if _, err := exec.LookPath("nuclei"); err != nil {
		log.Warn("nuclei not installed — skipping")
		return
	}
	aliveFile := outDir + "/alive_subs.txt"
	if !utils.FileExists(aliveFile) {
		log.Warn("No alive hosts")
		return
	}
	log.Info("Running nuclei (critical,high,medium)...")
	cmd := exec.Command("nuclei", "-l", aliveFile,
		"-severity", "critical,high,medium", "-silent", "-o", out)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Run()

	hits, _ := utils.ReadLines(out)
	log.Successf("Nuclei findings: %d → %s", len(hits), out)
}
