package services

import (
	"log"
	"math"
	"path/filepath"
	"strings"

	"github.com/atakanaydinbas/Secrets-and-Config-Leak-Scanner/utils"
)

// Scanner handles secret scanning operations
type Scanner struct {
	patterns []Pattern
}

// NewScanner creates a new scanner instance
func NewScanner() *Scanner {
	return &Scanner{
		patterns: GetSecretPatterns(),
	}
}

// ScanDirectory scans all files in a directory for secrets
func (s *Scanner) ScanDirectory(dirPath string) (*utils.ScanReport, error) {
	scanID := utils.GenerateUUID()
	report := utils.NewScanReport(scanID)

	files, err := utils.GetAllFiles(dirPath)
	if err != nil {
		return nil, err
	}

	filesScanned := 0
	for _, filePath := range files {
		if utils.IsTextFile(filePath) {
			secretMatches, err := s.scanFile(filePath)
			if err != nil {
				log.Printf("Error scanning file %s: %v", filePath, err)
				continue
			}

			for _, match := range secretMatches {
				report.AddSecret(match)
			}
			filesScanned++
		}
	}

	report.SetFilesScanned(filesScanned)
	return report, nil
}

// ScanFile scans a single file for secrets
func (s *Scanner) ScanFile(filePath string) (*utils.ScanReport, error) {
	scanID := utils.GenerateUUID()
	report := utils.NewScanReport(scanID)

	if !utils.IsTextFile(filePath) {
		report.SetFilesScanned(0)
		return report, nil
	}

	secretMatches, err := s.scanFile(filePath)
	if err != nil {
		return nil, err
	}

	for _, match := range secretMatches {
		report.AddSecret(match)
	}

	report.SetFilesScanned(1)
	return report, nil
}

// scanFile performs the actual scanning of a file
func (s *Scanner) scanFile(filePath string) ([]utils.SecretMatch, error) {
	lines, err := utils.ReadFileLines(filePath)
	if err != nil {
		return nil, err
	}

	var secretMatches []utils.SecretMatch
	relPath := filepath.Base(filePath)

	for lineNum, line := range lines {
		// Skip empty lines and comments
		trimmedLine := strings.TrimSpace(line)
		if trimmedLine == "" || strings.HasPrefix(trimmedLine, "#") || 
		   strings.HasPrefix(trimmedLine, "//") || strings.HasPrefix(trimmedLine, "/*") {
			continue
		}

		// Check each pattern against the line
		for _, pattern := range s.patterns {
			if regexMatches := pattern.Regex.FindAllStringIndex(line, -1); regexMatches != nil {
				for _, match := range regexMatches {
					secretMatch := utils.SecretMatch{
						File:     relPath,
						Type:     pattern.Name,
						Line:     lineNum + 1,
						Column:   match[0] + 1,
						Severity: s.getSeverity(pattern.Name),
					}

					// Additional entropy check for base64-like patterns
					if pattern.Name == utils.Base64Secret {
						matchedText := line[match[0]:match[1]]
						if s.calculateEntropy(matchedText) < 4.5 {
							continue // Skip low entropy matches
						}
					}

					secretMatches = append(secretMatches, secretMatch)
				}
			}
		}
	}

	return secretMatches, nil
}

// getSeverity returns the severity level for a secret type
func (s *Scanner) getSeverity(secretType utils.SecretType) string {
	switch secretType {
	case utils.AWSAccessKey, utils.AWSSecretKey, utils.GitHubToken, utils.PrivateKey:
		return "HIGH"
	case utils.SlackToken, utils.JWTToken, utils.APIKey, utils.DatabaseURL:
		return "MEDIUM"
	case utils.Password, utils.Base64Secret:
		return "LOW"
	default:
		return "LOW"
	}
}

// calculateEntropy calculates the Shannon entropy of a string
func (s *Scanner) calculateEntropy(data string) float64 {
	if len(data) == 0 {
		return 0
	}

	// Count character frequencies
	frequencies := make(map[rune]int)
	for _, char := range data {
		frequencies[char]++
	}

	// Calculate entropy
	entropy := 0.0
	length := float64(len(data))

	for _, freq := range frequencies {
		if freq > 0 {
			probability := float64(freq) / length
			entropy -= probability * math.Log2(probability)
		}
	}

	return entropy
}
