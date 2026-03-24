package utils

import (
	"crypto/tls"
	"io"
	"net/http"
	"strings"
	"time"
)

// NewHTTPClient returns a TLS-skipping http.Client for recon use
func NewHTTPClient(timeoutSec int) *http.Client {
	return &http.Client{
		Timeout: time.Duration(timeoutSec) * time.Second,
		Transport: &http.Transport{
			TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
			DisableKeepAlives:   false,
			MaxIdleConnsPerHost: 10,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
}

// HTTPResult holds a probed URL result
type HTTPResult struct {
	URL        string
	StatusCode int
	Body       string
	Headers    http.Header
	BodySize   int
}

// Probe sends an HTTP request and returns the result
func Probe(client *http.Client, method, targetURL, ua string,
	extraHeaders map[string]string, body string) (*HTTPResult, error) {

	var reqBody io.Reader
	if body != "" {
		reqBody = strings.NewReader(body)
	}

	req, err := http.NewRequest(method, targetURL, reqBody)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", ua)
	for k, v := range extraHeaders {
		req.Header.Set(k, v)
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20)) // cap at 1MB

	return &HTTPResult{
		URL:        targetURL,
		StatusCode: resp.StatusCode,
		Body:       string(respBody),
		Headers:    resp.Header,
		BodySize:   len(respBody),
	}, nil
}
