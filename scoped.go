package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"time"
)

// Model-scoped weekly limits, such as the separate weekly cap on Fable.
//
// Claude Code's status-line input carries only the all-models limits
// (five_hour, seven_day). The usage endpoint also lists limits scoped to one
// model. If Claude Code ever passes them on stdin as rate_limits.model_scoped,
// those are used; otherwise they are read from the endpoint, cached so the
// status line does not call it on every refresh.

const (
	usageEndpoint   = "https://api.anthropic.com/api/oauth/usage"
	keychainService = "Claude Code-credentials"
	scopedCacheTTL  = 2 * time.Minute
	scopedTimeout   = 2 * time.Second
)

// ScopedLimit is one weekly limit that applies to a single model.
type ScopedLimit struct {
	Name     string  `json:"display_name"`
	Percent  float64 `json:"utilization"`
	ResetsAt string  `json:"resets_at,omitempty"`
}

type usageLimit struct {
	Kind     string  `json:"kind"`
	Percent  float64 `json:"percent"`
	ResetsAt string  `json:"resets_at"`
	Scope    *struct {
		Model *struct {
			DisplayName string `json:"display_name"`
		} `json:"model"`
	} `json:"scope"`
}

type usageResponse struct {
	Limits []usageLimit `json:"limits"`
}

type scopedCache struct {
	FetchedAt int64         `json:"fetched_at"`
	OK        bool          `json:"ok"`
	Limits    []ScopedLimit `json:"limits"`
}

// modelScopedLimits returns the model-scoped weekly limits, from stdin when
// Claude Code provides them, else from the usage endpoint (cached). It returns
// nil when they cannot be read; the status line then shows nothing for them.
func modelScopedLimits(fromStdin []ScopedLimit) []ScopedLimit {
	if len(fromStdin) > 0 {
		return fromStdin
	}
	if cached, ok := readScopedCache(); ok {
		return cached.Limits
	}
	limits, err := fetchScopedLimits()
	writeScopedCache(limits, err == nil)
	if err != nil {
		return nil
	}
	return limits
}

func fetchScopedLimits() ([]ScopedLimit, error) {
	token, err := oauthToken()
	if err != nil || token == "" {
		return nil, fmt.Errorf("no token")
	}

	req, err := http.NewRequest("GET", usageEndpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("anthropic-beta", "oauth-2025-04-20")

	resp, err := (&http.Client{Timeout: scopedTimeout}).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}

	var usage usageResponse
	if err := json.NewDecoder(resp.Body).Decode(&usage); err != nil {
		return nil, err
	}

	var out []ScopedLimit
	for _, l := range usage.Limits {
		if l.Kind != "weekly_scoped" || l.Scope == nil || l.Scope.Model == nil || l.Scope.Model.DisplayName == "" {
			continue
		}
		out = append(out, ScopedLimit{Name: l.Scope.Model.DisplayName, Percent: l.Percent, ResetsAt: l.ResetsAt})
	}
	return out, nil
}

// oauthToken reads Claude Code's OAuth access token: the macOS Keychain, or
// ~/.claude/.credentials.json elsewhere.
func oauthToken() (string, error) {
	var data []byte
	var err error
	if runtime.GOOS == "darwin" {
		data, err = exec.Command("security", "find-generic-password", "-s", keychainService, "-w").Output()
	} else {
		var home string
		home, err = os.UserHomeDir()
		if err == nil {
			data, err = os.ReadFile(filepath.Join(home, ".claude", ".credentials.json"))
		}
	}
	if err != nil {
		return "", err
	}
	var creds struct {
		ClaudeAiOauth struct {
			AccessToken string `json:"accessToken"`
		} `json:"claudeAiOauth"`
	}
	if err := json.Unmarshal(data, &creds); err != nil {
		return "", err
	}
	return creds.ClaudeAiOauth.AccessToken, nil
}

func scopedCachePath() string {
	return filepath.Join(os.TempDir(), fmt.Sprintf("claude-usage-scoped-%d.json", os.Getuid()))
}

// readScopedCache returns a cached result younger than scopedCacheTTL. A cached
// failure counts too, so a failing endpoint is not retried on every refresh.
func readScopedCache() (*scopedCache, bool) {
	data, err := os.ReadFile(scopedCachePath())
	if err != nil {
		return nil, false
	}
	var c scopedCache
	if json.Unmarshal(data, &c) != nil || time.Since(time.Unix(c.FetchedAt, 0)) > scopedCacheTTL {
		return nil, false
	}
	return &c, true
}

func writeScopedCache(limits []ScopedLimit, ok bool) {
	data, err := json.Marshal(scopedCache{FetchedAt: time.Now().Unix(), OK: ok, Limits: limits})
	if err == nil {
		os.WriteFile(scopedCachePath(), data, 0600)
	}
}
