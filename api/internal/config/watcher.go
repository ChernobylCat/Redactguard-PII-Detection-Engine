// Package config provides hot-reload configuration management
package config

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"sync/atomic"
	"time"

	"github.com/fsnotify/fsnotify"
	"go.uber.org/zap"
)

// Config holds the current scanner configuration
type Config struct {
	Version        string                  `json:"version"`
	Scanner        ScannerConfig           `json:"scanner"`
	Rules          []Rule                  `json:"rules"`
	FieldOverrides map[string]Override     `json:"field_overrides,omitempty"`
}

// ScannerConfig holds scanner-level settings
type ScannerConfig struct {
	MaxInputSizeBytes      int `json:"max_input_size_bytes"`
	TimeoutMs              int `json:"timeout_ms"`
	ParallelThresholdBytes int `json:"parallel_threshold_bytes"`
}

// Rule defines a PII detection rule
type Rule struct {
	ID         string      `json:"id"`
	Type       string      `json:"type"`
	Enabled    bool        `json:"enabled"`
	Action     string      `json:"action"`
	MaskConfig *MaskConfig `json:"mask_config,omitempty"`
	HashConfig *HashConfig `json:"hash_config,omitempty"`
}

// MaskConfig for MASK action
type MaskConfig struct {
	ShowFirst      int    `json:"show_first"`
	ShowLast       int    `json:"show_last"`
	MaskChar       string `json:"mask_char"`
	PreserveDomain bool   `json:"preserve_domain"`
}

// HashConfig for HASH action
type HashConfig struct {
	Algorithm   string `json:"algorithm"`
	SaltFromEnv string `json:"salt_from_env,omitempty"`
	Truncate    int    `json:"truncate"`
}

// Override for field-level action overrides
type Override struct {
	Action string `json:"action"`
}

// DefaultConfig returns a sensible default configuration
func DefaultConfig() *Config {
	return &Config{
		Version: "1.0",
		Scanner: ScannerConfig{
			MaxInputSizeBytes:      1 << 20, // 1MB
			TimeoutMs:              50,
			ParallelThresholdBytes: 10 << 10, // 10KB
		},
		Rules: []Rule{
			{
				ID:      "email",
				Type:    "EMAIL",
				Enabled: true,
				Action:  "MASK",
				MaskConfig: &MaskConfig{
					ShowFirst:      1,
					MaskChar:       "*",
					PreserveDomain: true,
				},
			},
			{
				ID:      "credit_card",
				Type:    "CREDIT_CARD",
				Enabled: true,
				Action:  "HASH",
				HashConfig: &HashConfig{
					Algorithm:   "SHA256",
					SaltFromEnv: "REDACT_SALT",
					Truncate:    12,
				},
			},
			{
				ID:      "nik",
				Type:    "ID_CARD_ID",
				Enabled: true,
				Action:  "MASK",
				MaskConfig: &MaskConfig{
					ShowFirst: 6,
					MaskChar:  "X",
				},
			},
			{
				ID:      "phone",
				Type:    "PHONE_ID",
				Enabled: true,
				Action:  "DROP",
			},
		},
	}
}

// Validate checks the configuration for errors
func (c *Config) Validate() error {
	if len(c.Rules) == 0 {
		return fmt.Errorf("at least one rule is required")
	}

	for _, rule := range c.Rules {
		if rule.Action == "MASK" && rule.MaskConfig == nil {
			return fmt.Errorf("rule '%s' has MASK action but no mask_config", rule.ID)
		}
		if rule.Action == "HASH" && rule.HashConfig == nil {
			return fmt.Errorf("rule '%s' has HASH action but no hash_config", rule.ID)
		}
	}

	return nil
}

// ToJSON serializes config to JSON
func (c *Config) ToJSON() (string, error) {
	data, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	return string(data), nil
}

// Manager provides thread-safe config access with hot-reload
type Manager struct {
	current    atomic.Pointer[Config]
	configPath string
	logger     *zap.Logger
	onChange   []func(*Config)
	lastHash   [32]byte
}

// NewManager creates a new configuration manager
func NewManager(path string, logger *zap.Logger) (*Manager, error) {
	cm := &Manager{
		configPath: path,
		logger:     logger,
	}

	// Initial load
	if err := cm.reload(); err != nil {
		return nil, fmt.Errorf("initial config load failed: %w", err)
	}

	return cm, nil
}

// Get returns the current config (zero-allocation read)
func (cm *Manager) Get() *Config {
	return cm.current.Load()
}

// OnChange registers a callback for config changes
func (cm *Manager) OnChange(fn func(*Config)) {
	cm.onChange = append(cm.onChange, fn)
}

// WatchForChanges starts watching the config file for changes
func (cm *Manager) WatchForChanges(ctx context.Context) error {
	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		return fmt.Errorf("failed to create watcher: %w", err)
	}

	go func() {
		defer watcher.Close()

		// Debounce rapid changes (editor save = multiple events)
		var debounceTimer *time.Timer

		for {
			select {
			case event, ok := <-watcher.Events:
				if !ok {
					return
				}
				if event.Op&(fsnotify.Write|fsnotify.Create) != 0 {
					if debounceTimer != nil {
						debounceTimer.Stop()
					}
					debounceTimer = time.AfterFunc(100*time.Millisecond, func() {
						if err := cm.reload(); err != nil {
							cm.logger.Error("config reload failed", zap.Error(err))
						}
					})
				}
			case err, ok := <-watcher.Errors:
				if !ok {
					return
				}
				cm.logger.Error("watcher error", zap.Error(err))
			case <-ctx.Done():
				return
			}
		}
	}()

	return watcher.Add(cm.configPath)
}

func (cm *Manager) reload() error {
	data, err := os.ReadFile(cm.configPath)
	if err != nil {
		return fmt.Errorf("failed to read config: %w", err)
	}

	// Check if content actually changed
	hash := sha256.Sum256(data)
	if hash == cm.lastHash {
		return nil
	}

	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return fmt.Errorf("failed to parse config: %w", err)
	}

	// Validate config
	if err := cfg.Validate(); err != nil {
		return fmt.Errorf("invalid config: %w", err)
	}

	// Atomic swap
	cm.current.Store(&cfg)
	cm.lastHash = hash

	cm.logger.Info("config reloaded",
		zap.String("version", cfg.Version),
		zap.Int("rules", len(cfg.Rules)),
	)

	// Notify listeners (engine rebuild)
	for _, fn := range cm.onChange {
		fn(&cfg)
	}

	return nil
}
