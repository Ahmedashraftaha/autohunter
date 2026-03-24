package utils

import (
	"bufio"
	"fmt"
	"os"
	"strings"
	"time"
)

// Config holds all runtime configuration
type Config struct {
	Domain       string
	TargetsFile  string
	Wordlist     string
	RobbieList   string
	OutputDir    string
	GithubToken  string
	InteractshURL string
	Threads      int
	Delay        float64
	Timeout      int
	Depth        int
	SkipCrawl    bool
	UserAgent    string
	ExtraPorts   []string
	ConfigFile   string
}

// DefaultConfig returns sensible defaults
func DefaultConfig() *Config {
	return &Config{
		Wordlist:    "/home/admin/claude-bug-bounty/wordlists/common.txt",
		RobbieList:  "/home/admin/claude-bug-bounty/wordlists/robbie.txt",
		OutputDir:   fmt.Sprintf("recon_results_%s", time.Now().Format("2006-01-02_15-04-05")),
		Threads:     15,
		Delay:       0.1,
		Timeout:     10,
		Depth:       2,
		UserAgent:   "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
		ExtraPorts:  []string{"81", "3000", "3001", "8000", "8080", "8443", "9000", "9443", "10000"},
		ConfigFile:  os.ExpandEnv("$HOME/.autohunter_config"),
	}
}

// LoadConfigFile loads key=value pairs from ~/.autohunter_config
// This keeps secrets off the command line and out of the script
func (c *Config) LoadConfigFile() {
	f, err := os.Open(c.ConfigFile)
	if err != nil {
		return // config file is optional
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.SplitN(line, "=", 2)
		if len(parts) != 2 {
			continue
		}
		key := strings.TrimSpace(parts[0])
		val := strings.Trim(strings.TrimSpace(parts[1]), `"'`)

		switch key {
		case "GITHUB_TOKEN":
			if c.GithubToken == "" {
				c.GithubToken = val
			}
		case "INTERACTSH_URL":
			if c.InteractshURL == "" {
				c.InteractshURL = val
			}
		}
	}
}

// ActiveWordlist returns the best available wordlist
func (c *Config) ActiveWordlist() string {
	if _, err := os.Stat(c.RobbieList); err == nil {
		return c.RobbieList
	}
	return c.Wordlist
}

// LoadTargets returns list of domains from file or single domain
func (c *Config) LoadTargets() ([]string, error) {
	if c.TargetsFile != "" {
		return ReadLines(c.TargetsFile)
	}
	if c.Domain != "" {
		return []string{c.Domain}, nil
	}
	return nil, fmt.Errorf("no target specified")
}

// ReadLines reads non-empty, non-comment lines from a file
func ReadLines(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var lines []string
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line != "" && !strings.HasPrefix(line, "#") {
			lines = append(lines, line)
		}
	}
	return lines, scanner.Err()
}

// WriteLines appends lines to a file, creating it if needed
func WriteLines(path string, lines []string) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		return err
	}
	defer f.Close()
	w := bufio.NewWriter(f)
	for _, l := range lines {
		fmt.Fprintln(w, l)
	}
	return w.Flush()
}

// FileExists returns true if path exists and is not empty
func FileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Size() > 0
}

// UniqueLines deduplicates a slice preserving order
func UniqueLines(lines []string) []string {
	seen := make(map[string]bool)
	var out []string
	for _, l := range lines {
		if !seen[l] {
			seen[l] = true
			out = append(out, l)
		}
	}
	return out
}
