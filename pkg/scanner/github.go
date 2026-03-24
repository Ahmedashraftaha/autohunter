package scanner

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"autohunter/pkg/utils"
)

type githubResult struct {
	TotalCount int `json:"total_count"`
	Items      []struct {
		HTMLURL string `json:"html_url"`
	} `json:"items"`
}

// PhaseGithub searches GitHub for leaked secrets and checks .git exposure
func PhaseGithub(domain, outDir string, cfg *utils.Config, log *utils.Logger) {
	log.Phase("PHASE 2: GitHub Recon → " + domain)

	out    := outDir + "/github_leaks.txt"
	gitOut := outDir + "/git_exposed.txt"
	os.WriteFile(out, nil, 0644)
	os.WriteFile(gitOut, nil, 0644)

	org := strings.Split(domain, ".")[0]

	// ── GitHub API search ──
	if cfg.GithubToken == "" {
		log.Warn("No GitHub token — add GITHUB_TOKEN to ~/.autohunter_config")
	} else {
		queries := []string{
			fmt.Sprintf("org:%s https://", org),
			fmt.Sprintf("org:%s http://", org),
			fmt.Sprintf("org:%s ldap", org),
			fmt.Sprintf("org:%s ftp", org),
			fmt.Sprintf("org:%s password", org),
			fmt.Sprintf("org:%s secret", org),
			fmt.Sprintf("org:%s api_key", org),
			fmt.Sprintf("org:%s token", org),
			fmt.Sprintf("org:%s aws_access_key", org),
			fmt.Sprintf("org:%s db_password", org),
			fmt.Sprintf("org:%s private_key", org),
			domain + " password",
			domain + " secret",
			domain + " api_key",
			domain + " internal",
		}

		sem := make(chan struct{}, 2)
		var wg sync.WaitGroup
		for _, q := range queries {
			wg.Add(1)
			go func(query string) {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()

				res := githubAPISearch(cfg.GithubToken, query)
				if res == nil || res.TotalCount == 0 {
					return
				}
				line := fmt.Sprintf("[GITHUB] '%s' → %d results", query, res.TotalCount)
				log.Finding(line)
				lines := []string{line}
				for _, item := range res.Items {
					lines = append(lines, "  "+item.HTMLURL)
				}
				utils.WriteLines(out, lines)
				time.Sleep(3 * time.Second)
			}(q)
		}
		wg.Wait()
	}

	// ── .git exposure check ──
	alive, _ := utils.ReadLines(outDir + "/alive_subs.txt")
	if len(alive) == 0 {
		return
	}
	log.Info("Checking for exposed .git directories...")
	client := utils.NewHTTPClient(cfg.Timeout)
	sem := make(chan struct{}, cfg.Threads)
	var wg sync.WaitGroup

	for _, base := range alive {
		wg.Add(1)
		go func(b string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			b = strings.TrimRight(b, "/")
			r, err := utils.Probe(client, "GET", b+"/.git/HEAD", cfg.UserAgent, nil, "")
			if err != nil || r.StatusCode != 200 || r.BodySize < 10 {
				return
			}
			if !strings.Contains(r.Body, "ref:") {
				return
			}
			line := fmt.Sprintf("[GIT-EXPOSED] %s/.git/HEAD (%d bytes)", b, r.BodySize)
			hint := fmt.Sprintf("  → Dump: git-dumper %s/.git/ ./dump/", b)
			log.Finding(line)
			utils.WriteLines(gitOut, []string{line, hint})
			utils.WriteLines(out, []string{line})
		}(base)
	}
	wg.Wait()

	leaks, _ := utils.ReadLines(out)
	log.Successf("GitHub findings: %d → %s", len(leaks), out)
}

func githubAPISearch(token, query string) *githubResult {
	apiURL := fmt.Sprintf("https://api.github.com/search/code?q=%s&per_page=10",
		url.QueryEscape(query))
	req, err := http.NewRequest("GET", apiURL, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("Authorization", "token "+token)
	req.Header.Set("Accept", "application/vnd.github.v3+json")
	req.Header.Set("User-Agent", "AutoHunter-BugBounty")

	client := utils.NewHTTPClient(15)
	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	var res githubResult
	json.Unmarshal(body, &res)
	return &res
}
