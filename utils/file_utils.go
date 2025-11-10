package utils

import (
	"bufio"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/mholt/archiver/v3"
)

// CreateTempDir creates a temporary directory
func CreateTempDir(prefix string) (string, error) {
	return os.MkdirTemp("", prefix)
}

// CleanupDir removes a directory and all its contents
func CleanupDir(dir string) error {
	return os.RemoveAll(dir)
}

// ExtractZipFile extracts a ZIP file to a destination directory
func ExtractZipFile(zipPath, destDir string) error {
	return archiver.Unarchive(zipPath, destDir)
}

// SaveUploadedFile saves an uploaded file to disk
func SaveUploadedFile(src io.Reader, destPath string) error {
	// Ensure destination directory exists
	dir := filepath.Dir(destPath)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}

	// Create destination file
	dst, err := os.Create(destPath)
	if err != nil {
		return err
	}
	defer dst.Close()

	// Copy file content
	_, err = io.Copy(dst, src)
	return err
}

// GetAllFiles recursively gets all files in a directory
func GetAllFiles(rootDir string) ([]string, error) {
	var files []string

	err := filepath.Walk(rootDir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}

		// Skip directories and hidden files
		if !info.IsDir() && !strings.HasPrefix(info.Name(), ".") {
			files = append(files, path)
		}

		return nil
	})

	return files, err
}

// ReadFileLines reads a file and returns its lines with line numbers
func ReadFileLines(filePath string) ([]string, error) {
	file, err := os.Open(filePath)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	var lines []string
	scanner := bufio.NewScanner(file)
	
	for scanner.Scan() {
		lines = append(lines, scanner.Text())
	}

	return lines, scanner.Err()
}

// IsTextFile checks if a file is likely a text file based on its extension
func IsTextFile(filePath string) bool {
	ext := strings.ToLower(filepath.Ext(filePath))
	textExtensions := []string{
		".txt", ".md", ".yaml", ".yml", ".json", ".xml", ".ini", ".cfg", ".conf",
		".env", ".properties", ".config", ".toml", ".js", ".ts", ".py", ".go",
		".java", ".php", ".rb", ".rs", ".c", ".cpp", ".h", ".hpp", ".cs",
		".sh", ".bash", ".zsh", ".fish", ".ps1", ".bat", ".cmd", ".dockerfile",
		".sql", ".html", ".css", ".scss", ".sass", ".less", ".vue", ".jsx",
		".tsx", ".swift", ".kt", ".scala", ".clj", ".ex", ".eex", ".elm",
	}

	for _, textExt := range textExtensions {
		if ext == textExt {
			return true
		}
	}

	return false
}

// GetFileSize returns the size of a file in bytes
func GetFileSize(filePath string) (int64, error) {
	info, err := os.Stat(filePath)
	if err != nil {
		return 0, err
	}
	return info.Size(), nil
}
