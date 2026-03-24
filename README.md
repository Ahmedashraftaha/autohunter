# AutoHunter v4.0 — Go Edition
### Bug Bounty Recon Tool · Orwa Atyat Methodology

---

## Quick Start

```bash
# 1. Clone / copy the project
cd autohunter

# 2. Build and install (handles Go install if needed)
chmod +x install.sh && ./install.sh

# 3. Set secrets (never hardcode these)
nano ~/.autohunter_config
#   GITHUB_TOKEN="ghp_yourtoken"
#   INTERACTSH_URL="xxxx.oast.fun"

# 4. Run
autohunter linkdm.com
autohunter linkdm.com -i xxxx.oast.fun
autohunter -T targets.txt -w /path/to/wordlist.txt
```

---

## All Flags

| Flag | Short | Description |
|------|-------|-------------|
| `--wordlist` | `-w` | Primary wordlist path |
| `--robbie`   | `-r` | Random Robbie wordlist (preferred if exists) |
| `--github`   | `-g` | GitHub token (prefer config file) |
| `--interactsh` | `-i` | Interactsh/Collaborator URL |
| `--output`   | `-o` | Output directory |
| `--targets`  | `-T` | File with list of domains |
| `--threads`  | `-t` | Goroutine concurrency per phase (default 15) |
| `--delay`    | `-p` | Request delay in seconds (default 0.1) |
| `--timeout`  | `-x` | HTTP timeout per request (default 10s) |
| `--skip-crawl` | `-s` | Skip katana crawl phase |

---

## Phases

| # | Phase | Tools Used |
|---|-------|------------|
| 1 | Subdomain Discovery | subfinder, amass, crt.sh, rapiddns, wayback |
| 2 | GitHub Recon + .git exposure | GitHub API, built-in |
| 3 | Wayback / GAU URL Harvest | waybackurls, gau, CDX API |
| 4 | 403 Bypass | built-in (path + header techniques) |
| 5 | Directory Fuzzing | ffuf + Robbie wordlist |
| 6 | SSTI Detection | built-in polyglot payloads |
| 7 | SQL Injection | built-in (error + time-based blind) |
| 8 | XSS Detection | dalfox (preferred) or built-in |
| 9 | SSRF / LFI | built-in |
| 10 | Auth Bypass | built-in (default creds + panel detection) |
| 11 | IDOR / Privilege Escalation | built-in |
| 12 | Web Cache Deception | built-in (dual-request, all CDN headers) |
| 13 | Host Header Injection | built-in (6 headers) |
| 14 | CORS Misconfiguration | built-in (critical/medium/low grading) |
| 15 | Open Redirect | built-in (24 param names) |
| 16 | Sensitive Path Exposure | built-in (60+ paths) |
| 17 | Subdomain Takeover | subzy (preferred) or dig CNAME |
| 18 | Nuclei Scan | nuclei |
| 19 | Summary Report | built-in |

---

## Secrets Config (~/.autohunter_config)

```bash
# Create once — chmod 600 keeps it private
cat > ~/.autohunter_config << 'CONF'
GITHUB_TOKEN="ghp_yourtoken"
INTERACTSH_URL="xxxx.oast.fun"
CONF
chmod 600 ~/.autohunter_config
```

The tool auto-loads this file on every run.  
CLI flags (`-g`, `-i`) override the config file values.  
**Never hardcode tokens in source files.**

---

## Install Recommended Wordlists

```bash
# SecLists (industry standard)
git clone https://github.com/danielmiessler/SecLists

# Random Robbie (Orwa's recommendation)
git clone https://github.com/random-robbie/bruteforce-lists

autohunter target.com \
  -r ~/bruteforce-lists/http.txt \
  -w ~/SecLists/Discovery/Web-Content/raft-large-words.txt
```

---

## Install Optional Tools

```bash
# All tools that enhance the scan
go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install github.com/projectdiscovery/httpx/cmd/httpx@latest
go install github.com/projectdiscovery/katana/cmd/katana@latest
go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
go install github.com/lc/gau/v2/cmd/gau@latest
go install github.com/tomnomnom/waybackurls@latest
go install github.com/hahwul/dalfox/v2@latest
go install github.com/PentestPad/subzy@latest
sudo apt install amass ffuf sqlmap -y
```
