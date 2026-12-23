package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	DefaultProviderID     = "vendor.whatsapp.personal"
	DefaultRequestTimeout = 15 * time.Second
	DefaultMaxClockSkew   = 300 * time.Second
	MinHMACSecretBytes    = 32
)

// Config holds operator-supplied settings for the WhatsApp personal sidecar.
// Disabled by default: Enabled must be true in config or UCR_WHATSAPP_PERSONAL_ENABLED=1.
type Config struct {
	Enabled        bool
	ProviderID     string
	ListenKind     string // "unix" or "tcp"
	ListenAddr     string
	HMACSecret     []byte
	StateKey       [waStateKeyLen]byte
	ProxyURL       string
	StateDir       string
	RequestTimeout time.Duration
	MaxClockSkew   time.Duration
}

type rawConfig struct {
	Enabled          bool   `json:"enabled"`
	ProviderID       string `json:"provider_id"`
	ListenEndpoint   string `json:"listen_endpoint"`
	HMACSecretFile   string `json:"hmac_secret_file"`
	StateKeyFile     string `json:"state_key_file"`
	ProxyURL         string `json:"proxy_url"`
	StateDir         string `json:"state_dir"`
	RequestTimeoutMs int64  `json:"request_timeout_ms"`
	MaxClockSkewMs   int64  `json:"max_clock_skew_ms"`
}

// RedactedSummary returns a log-safe summary without secrets or proxy credentials.
func (c *Config) RedactedSummary() string {
	proxyInfo := "none"
	if c.ProxyURL != "" {
		if u, err := url.Parse(c.ProxyURL); err == nil {
			proxyInfo = u.Scheme + "://" + u.Host
		} else {
			proxyInfo = "<redacted>"
		}
	}
	return fmt.Sprintf("provider=%s listen=%s:%s proxy=%s state_dir=%s hmac_len=%d",
		c.ProviderID, c.ListenKind, c.ListenAddr, proxyInfo, c.StateDir, len(c.HMACSecret))
}

func LoadConfigFromFile(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config file: %w", err)
	}
	return ParseConfigJSON(data)
}

func ParseConfigJSON(data []byte) (*Config, error) {
	var raw rawConfig
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("parse config JSON: %w", err)
	}
	enabled := raw.Enabled
	if v := strings.TrimSpace(strings.ToLower(os.Getenv("UCR_WHATSAPP_PERSONAL_ENABLED"))); v == "1" || v == "true" {
		enabled = true
	}
	if !enabled {
		return nil, errors.New("whatsapp personal driver is disabled by default (set enabled=true or UCR_WHATSAPP_PERSONAL_ENABLED=1)")
	}
	providerID := strings.TrimSpace(raw.ProviderID)
	if providerID == "" {
		providerID = DefaultProviderID
	}
	if !strings.HasPrefix(providerID, "vendor.") {
		return nil, errors.New("provider_id must start with vendor.")
	}
	kind, addr, err := ParseLocalListenEndpoint(raw.ListenEndpoint)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(raw.HMACSecretFile) == "" {
		return nil, errors.New("hmac_secret_file is required")
	}
	secretBytes, err := os.ReadFile(strings.TrimSpace(raw.HMACSecretFile))
	if err != nil {
		return nil, fmt.Errorf("read hmac_secret_file: %w", err)
	}
	secret := normalizeHMACSecret(secretBytes)
	if len(secret) < MinHMACSecretBytes {
		return nil, fmt.Errorf("hmac secret must be at least %d bytes", MinHMACSecretBytes)
	}
	stateKeyPath := strings.TrimSpace(raw.StateKeyFile)
	if stateKeyPath == "" {
		stateKeyPath = strings.TrimSpace(os.Getenv("UCR_WHATSAPP_PERSONAL_STATE_KEY_FILE"))
	}
	var stateKey [waStateKeyLen]byte
	if stateKeyPath != "" {
		keyBytes, err := os.ReadFile(stateKeyPath)
		if err != nil {
			return nil, fmt.Errorf("read state_key_file: %w", err)
		}
		stateKey, err = ParseStateKeyBytes(keyBytes)
		if err != nil {
			return nil, err
		}
	} else {
		stateKey = DeriveStateKeyFromHMAC(secret)
	}
	proxyURL := strings.TrimSpace(raw.ProxyURL)
	if proxyURL != "" {
		u, err := url.Parse(proxyURL)
		if err != nil || u.Host == "" {
			return nil, errors.New("invalid proxy_url")
		}
		switch strings.ToLower(u.Scheme) {
		case "http", "https", "socks5", "socks5h":
		default:
			return nil, errors.New("proxy_url scheme must be http, https, socks5, or socks5h")
		}
	}
	stateDir := strings.TrimSpace(raw.StateDir)
	if stateDir == "" {
		stateDir = filepath.Join(os.TempDir(), "ucr-whatsapp-personal-state")
	}
	timeout := DefaultRequestTimeout
	if raw.RequestTimeoutMs > 0 {
		timeout = time.Duration(raw.RequestTimeoutMs) * time.Millisecond
	}
	skew := DefaultMaxClockSkew
	if raw.MaxClockSkewMs > 0 {
		skew = time.Duration(raw.MaxClockSkewMs) * time.Millisecond
	}
	return &Config{
		Enabled:        enabled,
		ProviderID:     providerID,
		ListenKind:     kind,
		ListenAddr:     addr,
		HMACSecret:     secret,
		StateKey:       stateKey,
		ProxyURL:       proxyURL,
		StateDir:       stateDir,
		RequestTimeout: timeout,
		MaxClockSkew:   skew,
	}, nil
}

// Match the runtime registry: trim valid UTF-8, preserve binary keys,
// and treat hex/base64 text as literal bytes.
func normalizeHMACSecret(b []byte) []byte {
	if utf8.Valid(b) {
		return bytes.TrimSpace(b)
	}
	return b
}

// ParseLocalListenEndpoint allows only unix:// absolute paths (without ..) or loopback TCP.
func ParseLocalListenEndpoint(endpoint string) (string, string, error) {
	ep := strings.TrimSpace(endpoint)
	if ep == "" {
		return "", "", errors.New("listen_endpoint is required")
	}
	if strings.HasPrefix(ep, "unix://") {
		p := strings.TrimPrefix(ep, "unix://")
		if p == "" || !filepath.IsAbs(p) {
			return "", "", errors.New("unix:// endpoint must be an absolute path")
		}
		for _, part := range strings.Split(p, "/") {
			if part == ".." {
				return "", "", errors.New("unix:// endpoint must not contain '..'")
			}
		}
		return "unix", filepath.Clean(p), nil
	}
	if strings.HasPrefix(ep, "http://") {
		u, err := url.Parse(ep)
		if err != nil || u.Host == "" {
			return "", "", errors.New("invalid http:// listen_endpoint")
		}
		host, port, err := net.SplitHostPort(u.Host)
		if err != nil || port == "" {
			return "", "", errors.New("http:// listen_endpoint must include an explicit port")
		}
		ip := net.ParseIP(host)
		if ip == nil || !ip.IsLoopback() {
			return "", "", errors.New("http:// listen_endpoint must bind strictly to loopback (127.0.0.1 or [::1])")
		}
		return "tcp", net.JoinHostPort(ip.String(), port), nil
	}
	return "", "", errors.New("listen_endpoint must use unix:// or loopback http://")
}
