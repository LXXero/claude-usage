package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"time"
)

// Model-scoped weekly limits, such as the separate weekly cap on Fable.
//
// Claude Code's status-line input carries only the all-models limits
// (five_hour, seven_day). The usage endpoint also lists limits scoped to one
// model. If Claude Code ever passes them on stdin as rate_limits.model_scoped,
// those are used; otherwise they are read from the endpoint.
//
// The endpoint rate-limits hard, and other tools (for example an
// orchestrator) may poll it with the same login, so a status line must ask
// rarely: one request per scopedCacheTTL per user (the cache file is shared
// by every tab), a User-Agent of claude-code/<version> (without it the
// endpoint reportedly applies a much stricter limit), and after a 429 or any
// failure no request until Retry-After or scopedFailBackoff has passed. The
// last good values are kept and shown while backing off.

const (
	usageEndpoint   = "https://api.anthropic.com/api/oauth/usage"
	keychainService = "Claude Code-credentials"
	scopedCacheTTL  = 5 * time.Minute
	scopedTimeout   = 2 * time.Second
	// After a 429 or another failure, wait at least this long (or the
	// server's Retry-After, if longer) before asking again.
	scopedFailBackoff = 30 * time.Minute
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
	// No request before this Unix time (set after a failure).
	RetryAt int64 `json:"retry_at,omitempty"`
}

// modelScopedLimits returns the model-scoped weekly limits, from stdin when
// Claude Code provides them, else from the usage endpoint (cached). It returns
// nil when they cannot be read; the status line then shows nothing for them.
func modelScopedLimits(fromStdin []ScopedLimit, version string) []ScopedLimit {
	if len(fromStdin) > 0 {
		return fromStdin
	}
	cached, _ := readScopedCacheAny()
	now := time.Now()
	if cached != nil {
		fresh := now.Sub(time.Unix(cached.FetchedAt, 0)) < scopedCacheTTL
		backingOff := cached.RetryAt > now.Unix()
		if fresh || backingOff {
			return cached.Limits
		}
	}
	limits, retryAfter, err := fetchScopedLimits(version)
	if err != nil {
		var last []ScopedLimit
		if cached != nil {
			last = cached.Limits
		}
		wait := scopedFailBackoff
		if retryAfter > wait {
			wait = retryAfter
		}
		writeScopedCache(scopedCache{FetchedAt: now.Unix(), OK: false, Limits: last, RetryAt: now.Add(wait).Unix()})
		return last
	}
	writeScopedCache(scopedCache{FetchedAt: now.Unix(), OK: true, Limits: limits})
	return limits
}

func fetchScopedLimits(version string) ([]ScopedLimit, time.Duration, error) {
	token, err := oauthToken()
	if err != nil || token == "" {
		return nil, 0, fmt.Errorf("no token")
	}

	req, err := http.NewRequest("GET", usageEndpoint, nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("anthropic-beta", "oauth-2025-04-20")
	if version == "" {
		version = "unknown"
	}
	req.Header.Set("User-Agent", "claude-code/"+version)

	resp, err := (&http.Client{Timeout: scopedTimeout}).Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		var retryAfter time.Duration
		if secs, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && secs > 0 {
			retryAfter = time.Duration(secs) * time.Second
		}
		return nil, retryAfter, fmt.Errorf("status %d", resp.StatusCode)
	}

	var usage usageResponse
	if err := json.NewDecoder(resp.Body).Decode(&usage); err != nil {
		return nil, 0, err
	}

	var out []ScopedLimit
	for _, l := range usage.Limits {
		if l.Kind != "weekly_scoped" || l.Scope == nil || l.Scope.Model == nil || l.Scope.Model.DisplayName == "" {
			continue
		}
		out = append(out, ScopedLimit{Name: l.Scope.Model.DisplayName, Percent: l.Percent, ResetsAt: l.ResetsAt})
	}
	return out, 0, nil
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

// readScopedCacheAny returns the cache file's contents whatever their age.
func readScopedCacheAny() (*scopedCache, bool) {
	data, err := os.ReadFile(scopedCachePath())
	if err != nil {
		return nil, false
	}
	var c scopedCache
	if json.Unmarshal(data, &c) != nil {
		return nil, false
	}
	return &c, true
}

// readScopedCache returns the cached limits if they are younger than
// scopedCacheTTL. It never makes a request.
func readScopedCache() (*scopedCache, bool) {
	c, ok := readScopedCacheAny()
	if !ok || time.Since(time.Unix(c.FetchedAt, 0)) > scopedCacheTTL {
		return nil, false
	}
	return c, true
}

func writeScopedCache(c scopedCache) {
	data, err := json.Marshal(c)
	if err == nil {
		os.WriteFile(scopedCachePath(), data, 0600)
	}
}
