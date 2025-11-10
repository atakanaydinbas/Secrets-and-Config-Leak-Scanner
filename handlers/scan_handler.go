package handlers

import (
	"fmt"
	"mime/multipart"
	"path/filepath"
	"strings"
	"time"

	"github.com/atakanaydinbas/Secrets-and-Config-Leak-Scanner/services"
	"github.com/atakanaydinbas/Secrets-and-Config-Leak-Scanner/utils"
	"github.com/gofiber/fiber/v2"
)

// ScanHandler handles file scanning requests
type ScanHandler struct {
	scanner   *services.Scanner
	uploadDir string
}

// NewScanHandler creates a new scan handler
func NewScanHandler(uploadDir string) *ScanHandler {
	return &ScanHandler{
		scanner:   services.NewScanner(),
		uploadDir: uploadDir,
	}
}

// ScanRequest represents a scan request body
type ScanRequest struct {
	FileContent string `json:"file_content,omitempty"`
	FileName    string `json:"file_name,omitempty"`
}

// HandleFileScan handles file upload and scanning
func (h *ScanHandler) HandleFileScan(c *fiber.Ctx) error {
	startTime := time.Now()

	// Try to get file from form first
	file, err := c.FormFile("file")
	if err == nil {
		return h.handleFormFileScan(c, file, startTime)
	}

	// If no form file, try to parse JSON body
	var request ScanRequest
	if err := c.BodyParser(&request); err != nil {
		return c.Status(400).JSON(fiber.Map{
			"error": "Invalid request format. Please upload a file or provide JSON with file_content and file_name",
		})
	}

	if request.FileContent == "" || request.FileName == "" {
		return c.Status(400).JSON(fiber.Map{
			"error": "file_content and file_name are required in JSON request",
		})
	}

	return h.handleJSONContentScan(c, request, startTime)
}

// handleFormFileScan handles form file upload scanning
func (h *ScanHandler) handleFormFileScan(c *fiber.Ctx, file *multipart.FileHeader, startTime time.Time) error {
	// Create temporary directory for this scan
	tempDir, err := utils.CreateTempDir("scan-")
	if err != nil {
		return c.Status(500).JSON(fiber.Map{
			"error": "Failed to create temporary directory",
		})
	}
	defer utils.CleanupDir(tempDir)

	// Save uploaded file
	filePath := filepath.Join(tempDir, file.Filename)
	if err := c.SaveFile(file, filePath); err != nil {
		return c.Status(500).JSON(fiber.Map{
			"error": "Failed to save uploaded file",
		})
	}

	// Check if it's a ZIP file
	if strings.ToLower(filepath.Ext(file.Filename)) == ".zip" {
		// Extract ZIP file
		extractDir := filepath.Join(tempDir, "extracted")
		if err := utils.ExtractZipFile(filePath, extractDir); err != nil {
			return c.Status(500).JSON(fiber.Map{
				"error": "Failed to extract ZIP file",
			})
		}
		filePath = extractDir
	}

	// Scan the file or directory
	var report *utils.ScanReport
	if strings.ToLower(filepath.Ext(file.Filename)) == ".zip" {
		report, err = h.scanner.ScanDirectory(filePath)
	} else {
		report, err = h.scanner.ScanFile(filePath)
	}

	if err != nil {
		return c.Status(500).JSON(fiber.Map{
			"error": fmt.Sprintf("Scan failed: %v", err),
		})
	}

	report.SetDuration(time.Since(startTime))

	return c.JSON(report)
}

// handleJSONContentScan handles JSON content scanning
func (h *ScanHandler) handleJSONContentScan(c *fiber.Ctx, request ScanRequest, startTime time.Time) error {
	// Create temporary directory for this scan
	tempDir, err := utils.CreateTempDir("scan-")
	if err != nil {
		return c.Status(500).JSON(fiber.Map{
			"error": "Failed to create temporary directory",
		})
	}
	defer utils.CleanupDir(tempDir)

	// Save content to temporary file
	filePath := filepath.Join(tempDir, request.FileName)
	if err := utils.SaveUploadedFile(strings.NewReader(request.FileContent), filePath); err != nil {
		return c.Status(500).JSON(fiber.Map{
			"error": "Failed to save file content",
		})
	}

	// Scan the file
	report, err := h.scanner.ScanFile(filePath)
	if err != nil {
		return c.Status(500).JSON(fiber.Map{
			"error": fmt.Sprintf("Scan failed: %v", err),
		})
	}

	report.SetDuration(time.Since(startTime))

	return c.JSON(report)
}

// HandleHealthCheck handles health check requests
func (h *ScanHandler) HandleHealthCheck(c *fiber.Ctx) error {
	return c.JSON(fiber.Map{
		"status":    "healthy",
		"service":   "Secrets and Config Leak Scanner",
		"version":   "1.0.0",
		"timestamp": time.Now(),
	})
}
