// RedactGuard API Server
//
// This is the main entry point for the RedactGuard sidecar API.
// It initializes the Rust scanner engine and starts the HTTP/gRPC servers.
package main

import (
	"context"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/gofiber/fiber/v2/middleware/compress"
	"github.com/gofiber/fiber/v2/middleware/cors"
	"github.com/gofiber/fiber/v2/middleware/limiter"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"

	"github.com/redactguard/api/internal/api"
	"github.com/redactguard/api/internal/config"
	"github.com/redactguard/api/internal/engine"
)

func main() {
	// Parse flags
	var (
		configPath  = flag.String("config", "/etc/redactguard/config.json", "Path to configuration file")
		httpAddr    = flag.String("http-addr", ":7070", "HTTP server address")
		metricsAddr = flag.String("metrics-addr", ":9090", "Metrics server address")
		logLevel    = flag.String("log-level", "info", "Log level (debug, info, warn, error)")
	)
	flag.Parse()

	// Initialize logger
	logger := initLogger(*logLevel)
	defer logger.Sync()

	logger.Info("starting RedactGuard",
		zap.String("config", *configPath),
		zap.String("http_addr", *httpAddr),
		zap.String("metrics_addr", *metricsAddr),
	)

	// Load configuration
	configManager, err := config.NewManager(*configPath, logger)
	if err != nil {
		// Use default config if file doesn't exist
		logger.Warn("config file not found, using defaults", zap.Error(err))
		defaultCfg := config.DefaultConfig()
		configJSON, _ := defaultCfg.ToJSON()

		// Initialize with default config
		configManager = nil // We'll create a simple wrapper
		initWithDefaultConfig(configJSON, logger)
	}

	// Initialize Rust engine
	bridge := engine.NewBridge()

	if configManager != nil {
		cfg := configManager.Get()
		configJSON, err := cfg.ToJSON()
		if err != nil {
			logger.Fatal("failed to serialize config", zap.Error(err))
		}

		if err := bridge.Init(configJSON); err != nil {
			logger.Fatal("failed to initialize engine", zap.Error(err))
		}

		// Register config change handler
		configManager.OnChange(func(newCfg *config.Config) {
			configJSON, err := newCfg.ToJSON()
			if err != nil {
				logger.Error("failed to serialize new config", zap.Error(err))
				return
			}
			if err := bridge.ReloadConfig(configJSON); err != nil {
				logger.Error("failed to reload engine config", zap.Error(err))
			} else {
				logger.Info("engine config reloaded")
			}
		})

		// Start config watcher
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		if err := configManager.WatchForChanges(ctx); err != nil {
			logger.Warn("failed to start config watcher", zap.Error(err))
		}
	} else {
		// Initialize with default config
		defaultCfg := config.DefaultConfig()
		configJSON, _ := defaultCfg.ToJSON()
		if err := bridge.Init(configJSON); err != nil {
			logger.Fatal("failed to initialize engine with defaults", zap.Error(err))
		}
	}

	// Create handlers
	handler := api.NewHandler(bridge, configManager, logger)

	// Create Fiber app
	app := fiber.New(fiber.Config{
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 10 * time.Second,
		IdleTimeout:  120 * time.Second,
		BodyLimit:    10 * 1024 * 1024, // 10MB max body
		Concurrency:  256 * 1024,
	})

	// Middleware
	app.Use(api.RecoveryMiddleware(logger))
	app.Use(api.SecurityHeadersMiddleware())
	app.Use(api.MetricsMiddleware())
	app.Use(compress.New())
	app.Use(cors.New(cors.Config{
		AllowOrigins: "*",
		AllowMethods: "GET,POST",
		AllowHeaders: "Content-Type",
	}))
	app.Use(limiter.New(limiter.Config{
		Max:               10000,
		Expiration:        1 * time.Second,
		LimiterMiddleware: limiter.SlidingWindow{},
	}))

	// Routes
	app.Get("/health", handler.HealthHandler)
	app.Get("/ready", handler.ReadyHandler)

	v1 := app.Group("/v1")
	v1.Post("/scrub", handler.ScrubHandler)
	v1.Get("/config", handler.ConfigHandler)

	// Start metrics server
	go func() {
		mux := http.NewServeMux()
		mux.Handle("/metrics", promhttp.Handler())
		logger.Info("metrics server starting", zap.String("addr", *metricsAddr))
		if err := http.ListenAndServe(*metricsAddr, mux); err != nil {
			logger.Error("metrics server error", zap.Error(err))
		}
	}()

	// Start HTTP server
	go func() {
		logger.Info("HTTP server starting", zap.String("addr", *httpAddr))
		if err := app.Listen(*httpAddr); err != nil {
			logger.Fatal("HTTP server error", zap.Error(err))
		}
	}()

	// Wait for shutdown signal
	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	<-quit

	logger.Info("shutting down...")

	// Graceful shutdown
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	if err := app.ShutdownWithContext(ctx); err != nil {
		logger.Error("shutdown error", zap.Error(err))
	}

	logger.Info("shutdown complete")
}

func initLogger(level string) *zap.Logger {
	var zapLevel zapcore.Level
	switch level {
	case "debug":
		zapLevel = zapcore.DebugLevel
	case "warn":
		zapLevel = zapcore.WarnLevel
	case "error":
		zapLevel = zapcore.ErrorLevel
	default:
		zapLevel = zapcore.InfoLevel
	}

	config := zap.Config{
		Level:            zap.NewAtomicLevelAt(zapLevel),
		Development:      false,
		Encoding:         "json",
		EncoderConfig:    zap.NewProductionEncoderConfig(),
		OutputPaths:      []string{"stdout"},
		ErrorOutputPaths: []string{"stderr"},
	}

	logger, err := config.Build()
	if err != nil {
		panic(fmt.Sprintf("failed to create logger: %v", err))
	}

	return logger
}

func initWithDefaultConfig(configJSON string, logger *zap.Logger) {
	logger.Info("using default configuration")
}
