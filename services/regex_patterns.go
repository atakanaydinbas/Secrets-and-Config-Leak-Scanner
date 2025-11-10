package services

import (
	"regexp"

	"github.com/atakanaydinbas/Secrets-and-Config-Leak-Scanner/utils"
)

// Pattern represents a regex pattern for detecting secrets
type Pattern struct {
	Name    utils.SecretType
	Regex   *regexp.Regexp
	Entropy int // Minimum entropy score
}

// GetSecretPatterns returns all regex patterns for secret detection
func GetSecretPatterns() []Pattern {
	patterns := []Pattern{
		// AWS Access Key - both actual format and environment variables
		{
			Name:  utils.AWSAccessKey,
			Regex: regexp.MustCompile(`AKIA[0-9A-Z]{16}`),
		},
		{
			Name:  utils.AWSAccessKey,
			Regex: regexp.MustCompile(`(?i)(aws_access_key_id|aws_access_key)\s*[:=]\s*["']?([A-Za-z0-9]{3,})["']?`),
		},
		// AWS Secret Key - both actual format and environment variables
		{
			Name:  utils.AWSSecretKey,
			Regex: regexp.MustCompile(`[A-Za-z0-9/+=]{40}`),
		},
		{
			Name:  utils.AWSSecretKey,
			Regex: regexp.MustCompile(`(?i)(aws_secret_key|aws_secret_access_key)\s*[:=]\s*["']?([A-Za-z0-9/+=]{8,})["']?`),
		},
		// Minio credentials
		{
			Name:  utils.APIKey,
			Regex: regexp.MustCompile(`(?i)(minio_access_key|minio_secret_key)\s*[:=]\s*["']?([A-Za-z0-9]{3,})["']?`),
		},
		{
			Name:  utils.GitHubToken,
			Regex: regexp.MustCompile(`ghp_[0-9a-zA-Z]{36}`),
		},
		{
			Name:  utils.SlackToken,
			Regex: regexp.MustCompile(`xox[baprs]-[0-9a-zA-Z]{10,48}`),
		},
		{
			Name:  utils.JWTToken,
			Regex: regexp.MustCompile(`eyJ[A-Za-z0-9_-]+?\.[A-Za-z0-9._-]+?\.[A-Za-z0-9._-]+`),
		},
		{
			Name:  utils.Base64Secret,
			Regex: regexp.MustCompile(`[A-Za-z0-9+/]{20,}={0,2}`),
		},
		{
			Name:  utils.APIKey,
			Regex: regexp.MustCompile(`(?i)api[_-]?key\s*[:=]\s*["']?([a-zA-Z0-9_-]{20,})["']?`),
		},
		{
			Name:  utils.Password,
			Regex: regexp.MustCompile(`(?i)password\s*[:=]\s*["']?([^\s"']{8,})["']?`),
		},
		{
			Name:  utils.PrivateKey,
			Regex: regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`),
		},
		{
			Name:  utils.DatabaseURL,
			Regex: regexp.MustCompile(`(?i)(mongodb|mysql|postgres|redis)://[^\s]+`),
		},
	}

	return patterns
}
