package main

import (
	"log"
	"os"

	"github.com/atakanaydinbas/Secrets-and-Config-Leak-Scanner/routes"
	"github.com/gofiber/fiber/v2"
	"github.com/joho/godotenv"
)

func main() {
	// Load environment variables
	if err := godotenv.Load(); err != nil {
		log.Println("Warning: .env file not found")
	}

	// Get port from environment, default to 8080
	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}

	// Create uploads directory if it doesn't exist
	uploadDir := os.Getenv("UPLOAD_DIR")
	if uploadDir == "" {
		uploadDir = "./uploads"
	}
	
	if err := os.MkdirAll(uploadDir, 0755); err != nil {
		log.Printf("Warning: Failed to create upload directory: %v", err)
	}

	// Create Fiber app
	app := fiber.New(fiber.Config{
		BodyLimit: 50 * 1024 * 1024, // 50MB body limit
		AppName:   "Secrets and Config Leak Scanner v1.0.0",
	})

	// Setup routes
	routes.SetupRoutes(app)

	// Start server
	log.Printf("🚀 Server starting on port %s", port)
	log.Printf("📁 Upload directory: %s", uploadDir)
	log.Printf("🔍 Secrets scanner ready!")
	log.Printf("📖 API documentation available at: http://localhost:%s", port)

	if err := app.Listen(":" + port); err != nil {
		log.Fatalf("Failed to start server: %v", err)
	}
}
