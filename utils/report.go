package utils

import (
	"time"
)

// SecretType represents different types of secrets
type SecretType string

const (
	AWSAccessKey    SecretType = "AWS_ACCESS_KEY"
	AWSSecretKey    SecretType = "AWS_SECRET_KEY"
	GitHubToken     SecretType = "GITHUB_TOKEN"
	SlackToken      SecretType = "SLACK_TOKEN"
	JWTToken        SecretType = "JWT_TOKEN"
	Base64Secret    SecretType = "BASE64_SECRET"
	APIKey          SecretType = "API_KEY"
	Password        SecretType = "PASSWORD"
	PrivateKey      SecretType = "PRIVATE_KEY"
	DatabaseURL     SecretType = "DATABASE_URL"
)

// SecretMatch represents a found secret
type SecretMatch struct {
	File     string     `json:"file"`
	Type     SecretType `json:"type"`
	Line     int        `json:"line"`
	Column   int        `json:"column,omitempty"`
	Severity string     `json:"severity"`
}

// ScanReport represents the complete scan report
type ScanReport struct {
	ScanID       string         `json:"scan_id"`
	FilesScanned int            `json:"files_scanned"`
	SecretsFound []SecretMatch  `json:"secrets_found"`
	ScanTime     time.Time      `json:"scan_time"`
	Duration     time.Duration  `json:"duration"`
	Status       string         `json:"status"`
}

// NewScanReport creates a new scan report
func NewScanReport(scanID string) *ScanReport {
	return &ScanReport{
		ScanID:       scanID,
		SecretsFound: make([]SecretMatch, 0),
		ScanTime:     time.Now(),
		Status:       "completed",
	}
}

// AddSecret adds a secret match to the report
func (r *ScanReport) AddSecret(secret SecretMatch) {
	r.SecretsFound = append(r.SecretsFound, secret)
}

// SetDuration sets the scan duration
func (r *ScanReport) SetDuration(duration time.Duration) {
	r.Duration = duration
}

// SetFilesScanned sets the number of files scanned
func (r *ScanReport) SetFilesScanned(count int) {
	r.FilesScanned = count
}
