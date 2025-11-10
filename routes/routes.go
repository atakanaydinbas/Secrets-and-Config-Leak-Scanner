package routes

import (
	"os"

	"github.com/atakanaydinbas/Secrets-and-Config-Leak-Scanner/handlers"
	"github.com/gofiber/fiber/v2"
	"github.com/gofiber/fiber/v2/middleware/cors"
	"github.com/gofiber/fiber/v2/middleware/logger"
	"github.com/gofiber/fiber/v2/middleware/recover"
)

// SetupRoutes configures all the routes for the application
func SetupRoutes(app *fiber.App) {
	// Middleware
	app.Use(recover.New())
	app.Use(logger.New(logger.Config{
		Format: "${time} ${method} ${path} - ${status} - ${latency}\n",
	}))
	app.Use(cors.New(cors.Config{
		AllowOrigins: "*",
		AllowMethods: "GET,POST,PUT,DELETE,OPTIONS",
		AllowHeaders: "Content-Type, Authorization",
	}))

	// Get upload directory from environment
	uploadDir := os.Getenv("UPLOAD_DIR")
	if uploadDir == "" {
		uploadDir = "./uploads"
	}

	// Initialize handlers
	scanHandler := handlers.NewScanHandler(uploadDir)
	githubHandler := handlers.NewGitHubHandler()

	// API v1 routes
	v1 := app.Group("/v1")

	// Health check endpoint
	v1.Get("/health", scanHandler.HandleHealthCheck)

	// File scanning endpoints
	v1.Post("/scan", scanHandler.HandleFileScan)

	// GitHub scanning endpoints
	v1.Post("/scan/github", githubHandler.HandleGitHubScan)

	// Root endpoint
	app.Get("/", func(c *fiber.Ctx) error {
		return c.JSON(fiber.Map{
			"service":     "Secrets and Config Leak Scanner",
			"version":     "1.0.0",
			"description": "API for scanning files and GitHub repositories for secrets and configuration leaks",
			"endpoints": fiber.Map{
				"health":        "GET /v1/health",
				"scan_file":     "POST /v1/scan",
				"scan_github":   "POST /v1/scan/github",
			},
		})
	})
}
