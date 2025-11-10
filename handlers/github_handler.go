package handlers

import (
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/atakanaydinbas/Secrets-and-Config-Leak-Scanner/services"
	"github.com/atakanaydinbas/Secrets-and-Config-Leak-Scanner/utils"
	"github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/gofiber/fiber/v2"
)

// GitHubHandler handles GitHub repository scanning
type GitHubHandler struct {
	scanner *services.Scanner
}

// NewGitHubHandler creates a new GitHub handler
func NewGitHubHandler() *GitHubHandler {
	return &GitHubHandler{
		scanner: services.NewScanner(),
	}
}

// GitHubScanRequest represents a GitHub scan request
type GitHubScanRequest struct {
	RepoURL string `json:"repo_url" validate:"required"`
	Branch  string `json:"branch,omitempty"`
	Depth   int    `json:"depth,omitempty"`
}

// HandleGitHubScan handles GitHub repository scanning
func (h *GitHubHandler) HandleGitHubScan(c *fiber.Ctx) error {
	startTime := time.Now()

	var request GitHubScanRequest
	if err := c.BodyParser(&request); err != nil {
		return c.Status(400).JSON(fiber.Map{
			"error": "Invalid JSON format",
		})
	}

	if request.RepoURL == "" {
		return c.Status(400).JSON(fiber.Map{
			"error": "repo_url is required",
		})
	}

	// Validate GitHub URL
	if !h.isValidGitHubURL(request.RepoURL) {
		return c.Status(400).JSON(fiber.Map{
			"error": "Invalid GitHub repository URL",
		})
	}

	// Set default branch if not provided
	if request.Branch == "" {
		request.Branch = "main"
	}

	// Set default depth for shallow clone
	if request.Depth == 0 {
		request.Depth = 1
	}

	// Create temporary directory for cloning
	tempDir, err := utils.CreateTempDir("github-scan-")
	if err != nil {
		return c.Status(500).JSON(fiber.Map{
			"error": "Failed to create temporary directory",
		})
	}
	defer utils.CleanupDir(tempDir)

	// Clone the repository
	log.Printf("Cloning repository: %s, branch: %s", request.RepoURL, request.Branch)
	
	cloneOptions := &git.CloneOptions{
		URL:           request.RepoURL,
		Depth:         request.Depth,
		SingleBranch:  true,
		ReferenceName: plumbing.ReferenceName(fmt.Sprintf("refs/heads/%s", request.Branch)),
		Progress:      nil, // You can add progress tracking here
	}

	_, err = git.PlainClone(tempDir, false, cloneOptions)
	if err != nil {
		// Try with 'master' branch if 'main' fails
		if request.Branch == "main" {
			request.Branch = "master"
			cloneOptions.ReferenceName = plumbing.ReferenceName(fmt.Sprintf("refs/heads/%s", request.Branch))
			_, err = git.PlainClone(tempDir, false, cloneOptions)
		}
		
		if err != nil {
			return c.Status(500).JSON(fiber.Map{
				"error": fmt.Sprintf("Failed to clone repository: %v", err),
			})
		}
	}

	log.Printf("Successfully cloned repository to: %s", tempDir)

	// Scan the cloned repository
	report, err := h.scanner.ScanDirectory(tempDir)
	if err != nil {
		return c.Status(500).JSON(fiber.Map{
			"error": fmt.Sprintf("Scan failed: %v", err),
		})
	}

	report.SetDuration(time.Since(startTime))

	// Add metadata about the GitHub scan
	response := fiber.Map{
		"scan_id":        report.ScanID,
		"files_scanned":  report.FilesScanned,
		"secrets_found":  report.SecretsFound,
		"scan_time":      report.ScanTime,
		"duration":       report.Duration,
		"status":         report.Status,
		"repository":     request.RepoURL,
		"branch":         request.Branch,
		"clone_depth":    request.Depth,
	}

	return c.JSON(response)
}

// isValidGitHubURL validates if the URL is a valid GitHub repository URL
func (h *GitHubHandler) isValidGitHubURL(url string) bool {
	// Remove trailing slash and .git suffix
	url = strings.TrimSuffix(url, "/")
	url = strings.TrimSuffix(url, ".git")

	// Check if URL starts with GitHub domain
	validPrefixes := []string{
		"https://github.com/",
		"http://github.com/",
		"git@github.com:",
	}

	for _, prefix := range validPrefixes {
		if strings.HasPrefix(url, prefix) {
			// Extract the part after the domain
			var repoPath string
			if strings.HasPrefix(url, "git@github.com:") {
				repoPath = strings.TrimPrefix(url, "git@github.com:")
			} else {
				repoPath = strings.TrimPrefix(url, prefix)
			}

			// Check if it has the format owner/repo
			parts := strings.Split(repoPath, "/")
			if len(parts) >= 2 && parts[0] != "" && parts[1] != "" {
				return true
			}
		}
	}

	return false
}
