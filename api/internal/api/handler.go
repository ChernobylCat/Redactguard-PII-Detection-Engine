// Package api provides HTTP and gRPC handlers for the RedactGuard API
package api

import (
	"strconv"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/redactguard/api/internal/config"
	"github.com/redactguard/api/internal/engine"
	"go.uber.org/zap"
)

// Handler provides HTTP request handling
type Handler struct {
	engine *engine.Bridge
	config *config.Manager
	logger *zap.Logger
}

// NewHandler creates a new API handler
func NewHandler(engine *engine.Bridge, config *config.Manager, logger *zap.Logger) *Handler {
	return &Handler{
		engine: engine,
		config: config,
		logger: logger,
	}
}

// ScrubRequest is the request body for /v1/scrub
// It accepts any JSON payload
type ScrubRequest = map[string]interface{}

// ScrubResponse is the response body for /v1/scrub
type ScrubResponse struct {
	Data     interface{}   `json:"data"`
	Metadata *ScrubMetadata `json:"metadata,omitempty"`
}

// ScrubMetadata contains information about the redaction
type ScrubMetadata struct {
	Redactions  []Redaction `json:"redactions"`
	DurationUs  int64       `json:"duration_us"`
	InputBytes  int         `json:"input_bytes"`
}

// Redaction describes a single redacted field
type Redaction struct {
	Path   string `json:"path"`
	Rule   string `json:"rule"`
	Action string `json:"action"`
}

// ScrubHandler handles POST /v1/scrub
func (h *Handler) ScrubHandler(c *fiber.Ctx) error {
	start := time.Now()

	// Get raw body - zero copy from Fiber
	body := c.Body()

	if len(body) == 0 {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
			"error": "empty payload",
		})
	}

	cfg := h.config.Get()

	if len(body) > cfg.Scanner.MaxInputSizeBytes {
		return c.Status(fiber.StatusRequestEntityTooLarge).JSON(fiber.Map{
			"error":     "payload too large",
			"max_bytes": cfg.Scanner.MaxInputSizeBytes,
		})
	}

	// Call Rust engine
	result, err := h.engine.Scrub(body)
	if err != nil {
		h.logger.Error("scrub failed", zap.Error(err))
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{
			"error": "engine error",
		})
	}

	duration := time.Since(start)

	// Set performance headers
	c.Set("X-Redact-Count", strconv.Itoa(result.RedactionCount))
	c.Set("X-Redact-Duration-Us", strconv.FormatInt(duration.Microseconds(), 10))

	// Check if caller wants metadata
	if c.Query("metadata") == "true" {
		// Parse the scrubbed result to return as structured JSON
		c.Set("Content-Type", "application/json")
		return c.Status(fiber.StatusOK).JSON(fiber.Map{
			"data": fiber.Map{"_raw": string(result.Payload)},
			"metadata": fiber.Map{
				"redaction_count": result.RedactionCount,
				"duration_us":     duration.Microseconds(),
				"input_bytes":     len(body),
			},
		})
	}

	// Fast path: return just the scrubbed payload
	c.Set("Content-Type", "application/json")
	return c.Send(result.Payload)
}

// HealthHandler handles GET /health
func (h *Handler) HealthHandler(c *fiber.Ctx) error {
	if !h.engine.IsInitialized() {
		return c.Status(fiber.StatusServiceUnavailable).JSON(fiber.Map{
			"status": "unhealthy",
			"reason": "engine not initialized",
		})
	}

	return c.JSON(fiber.Map{
		"status": "healthy",
	})
}

// ReadyHandler handles GET /ready
func (h *Handler) ReadyHandler(c *fiber.Ctx) error {
	if !h.engine.IsInitialized() {
		return c.Status(fiber.StatusServiceUnavailable).JSON(fiber.Map{
			"status": "not ready",
		})
	}

	return c.JSON(fiber.Map{
		"status": "ready",
	})
}

// ConfigHandler handles GET /v1/config (for debugging)
func (h *Handler) ConfigHandler(c *fiber.Ctx) error {
	cfg := h.config.Get()
	return c.JSON(fiber.Map{
		"version": cfg.Version,
		"rules":   len(cfg.Rules),
	})
}
