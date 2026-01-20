// Package api provides middleware for the RedactGuard API
package api

import (
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"go.uber.org/zap"
)

var (
	requestsTotal = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "redactguard_requests_total",
			Help: "Total number of requests",
		},
		[]string{"method", "path", "status"},
	)

	requestDuration = promauto.NewHistogramVec(
		prometheus.HistogramOpts{
			Name:    "redactguard_request_duration_seconds",
			Help:    "Request duration in seconds",
			Buckets: []float64{0.0001, 0.0005, 0.001, 0.002, 0.005, 0.01, 0.025, 0.05, 0.1},
		},
		[]string{"method", "path"},
	)

	redactionsTotal = promauto.NewCounter(
		prometheus.CounterOpts{
			Name: "redactguard_redactions_total",
			Help: "Total number of redactions performed",
		},
	)

	payloadSizeBytes = promauto.NewHistogram(
		prometheus.HistogramOpts{
			Name:    "redactguard_payload_size_bytes",
			Help:    "Size of request payloads in bytes",
			Buckets: prometheus.ExponentialBuckets(100, 2, 15),
		},
	)
)

// MetricsMiddleware records request metrics
func MetricsMiddleware() fiber.Handler {
	return func(c *fiber.Ctx) error {
		start := time.Now()

		// Process request
		err := c.Next()

		// Record metrics
		duration := time.Since(start).Seconds()
		status := c.Response().StatusCode()

		requestsTotal.WithLabelValues(
			c.Method(),
			c.Path(),
			statusCodeBucket(status),
		).Inc()

		requestDuration.WithLabelValues(
			c.Method(),
			c.Path(),
		).Observe(duration)

		// Record payload size for POST requests
		if c.Method() == "POST" {
			payloadSizeBytes.Observe(float64(len(c.Body())))
		}

		return err
	}
}

// LoggingMiddleware logs requests
func LoggingMiddleware(logger *zap.Logger) fiber.Handler {
	return func(c *fiber.Ctx) error {
		start := time.Now()

		// Process request
		err := c.Next()

		// Log
		logger.Info("request",
			zap.String("method", c.Method()),
			zap.String("path", c.Path()),
			zap.Int("status", c.Response().StatusCode()),
			zap.Duration("duration", time.Since(start)),
			zap.Int("body_size", len(c.Body())),
		)

		return err
	}
}

// RecoveryMiddleware recovers from panics
func RecoveryMiddleware(logger *zap.Logger) fiber.Handler {
	return func(c *fiber.Ctx) error {
		defer func() {
			if r := recover(); r != nil {
				logger.Error("panic recovered",
					zap.Any("panic", r),
					zap.String("path", c.Path()),
				)
				c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{
					"error": "internal server error",
				})
			}
		}()

		return c.Next()
	}
}

// TimeoutMiddleware adds request timeouts
func TimeoutMiddleware(timeout time.Duration) fiber.Handler {
	return func(c *fiber.Ctx) error {
		// Fiber handles this via its config, but we can add custom logic here
		return c.Next()
	}
}

// SecurityHeadersMiddleware adds security headers
func SecurityHeadersMiddleware() fiber.Handler {
	return func(c *fiber.Ctx) error {
		c.Set("X-Content-Type-Options", "nosniff")
		c.Set("X-Frame-Options", "DENY")
		c.Set("X-XSS-Protection", "1; mode=block")
		c.Set("Cache-Control", "no-store")
		return c.Next()
	}
}

func statusCodeBucket(code int) string {
	switch {
	case code >= 200 && code < 300:
		return "2xx"
	case code >= 300 && code < 400:
		return "3xx"
	case code >= 400 && code < 500:
		return "4xx"
	case code >= 500:
		return "5xx"
	default:
		return "unknown"
	}
}

// IncrementRedactions increments the redactions counter
func IncrementRedactions(count int) {
	redactionsTotal.Add(float64(count))
}
