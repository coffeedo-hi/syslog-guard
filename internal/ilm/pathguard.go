package ilm

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"syslog-guard/internal/model"
)

// SanitizeIPForFilename sanitizes an IP address or host token into a safe filename component
// containing only characters in [0-9a-fA-F._-], with no path separators or ".." sequences.
func SanitizeIPForFilename(ip string) string {
	trimmed := strings.TrimSpace(ip)
	if trimmed == "" || trimmed == "." || trimmed == ".." {
		return "unknown"
	}

	var b strings.Builder
	b.Grow(len(trimmed))
	for i := 0; i < len(trimmed); i++ {
		c := trimmed[i]
		if (c >= '0' && c <= '9') ||
			(c >= 'a' && c <= 'f') ||
			(c >= 'A' && c <= 'F') ||
			c == '.' || c == '_' || c == '-' {
			b.WriteByte(c)
		} else {
			b.WriteByte('_')
		}
	}

	safe := b.String()
	for strings.Contains(safe, "..") {
		safe = strings.ReplaceAll(safe, "..", "_")
	}
	safe = strings.TrimLeft(safe, ".")
	if safe == "" || safe == "." || safe == ".." {
		return "unknown"
	}
	return safe
}

// ValidateArchiveRelPath validates that relPath resolves strictly inside baseDir,
// blocking null bytes, absolute paths, Windows drive letters, alternate data streams,
// ".." traversal segments (both "/" and "\"), and symlink escapes.
func ValidateArchiveRelPath(baseDir, relPath string) (string, error) {
	if strings.TrimSpace(baseDir) == "" {
		return "", errors.New("歸檔根目錄不可為空")
	}
	if strings.TrimSpace(relPath) == "" {
		return "", errors.New("歸檔相對路徑不可為空")
	}
	if strings.ContainsRune(relPath, '\x00') {
		return "", errors.New("歸檔路徑包含無效的空字元")
	}
	if strings.HasPrefix(relPath, "/") || strings.HasPrefix(relPath, "\\") {
		return "", errors.New("歸檔路徑不允許使用絕對路徑")
	}
	if strings.ContainsRune(relPath, ':') {
		return "", errors.New("歸檔路徑不允許包含磁碟機代號或冒號")
	}

	normalizedSlash := strings.ReplaceAll(relPath, "\\", "/")
	for _, seg := range strings.Split(normalizedSlash, "/") {
		if seg == ".." {
			return "", errors.New("歸檔路徑不允許包含上層目錄跳脫（..）")
		}
	}

	absBase, err := filepath.Abs(baseDir)
	if err != nil {
		return "", fmt.Errorf("解析歸檔根目錄失敗：%w", err)
	}
	absTarget, err := filepath.Abs(filepath.Join(absBase, filepath.FromSlash(normalizedSlash)))
	if err != nil {
		return "", fmt.Errorf("解析歸檔目標路徑失敗：%w", err)
	}

	if err := ensureStrictlyInside(absBase, absTarget); err != nil {
		return "", err
	}

	// Verify symlinks on baseDir and the deepest existing ancestor of absTarget do not escape.
	realBase, err := evalPathWithExistingAncestor(absBase)
	if err != nil {
		return "", fmt.Errorf("檢查歸檔根目錄符號連結失敗：%w", err)
	}
	realTarget, err := evalPathWithExistingAncestor(absTarget)
	if err != nil {
		return "", fmt.Errorf("檢查歸檔目標符號連結失敗：%w", err)
	}
	if err := ensureStrictlyInside(realBase, realTarget); err != nil {
		return "", errors.New("歸檔路徑透過符號連結跳脫歸檔目錄")
	}

	return absTarget, nil
}

func ensureStrictlyInside(base, target string) error {
	rel, err := filepath.Rel(base, target)
	if err != nil {
		return fmt.Errorf("驗證歸檔路徑範圍失敗：%w", err)
	}
	if rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return errors.New("歸檔路徑超出允許的歸檔根目錄")
	}
	return nil
}

// evalPathWithExistingAncestor resolves symlinks for the deepest existing prefix of path
// and re-attaches any non-existent trailing path components.
func evalPathWithExistingAncestor(path string) (string, error) {
	cleaned := filepath.Clean(path)
	var tail []string
	cur := cleaned

	for {
		resolved, err := filepath.EvalSymlinks(cur)
		if err == nil {
			for i := len(tail) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, tail[i])
			}
			return filepath.Clean(resolved), nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return cleaned, nil
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
	}
}

// ComputeFileSHA256 computes the lowercase 64-character hex SHA-256 digest of a file.
func ComputeFileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// VerifyArchiveIntegrity checks a cold archive record against the filesystem and its recorded SHA-256 hash.
// Returned status is one of "ok", "tampered", "missing", or "pruned".
func VerifyArchiveIntegrity(baseDir string, rec model.ArchiveRecord) (status string, actualHash string, err error) {
	if rec.VerifyStatus == "pruned" {
		return "pruned", "", nil
	}

	absPath, err := ValidateArchiveRelPath(baseDir, rec.RelPath)
	if err != nil {
		return "missing", "", err
	}

	if _, statErr := os.Stat(absPath); statErr != nil {
		if errors.Is(statErr, os.ErrNotExist) {
			return "missing", "", nil
		}
		return "", "", fmt.Errorf("讀取歸檔檔案資訊失敗：%w", statErr)
	}

	actualHash, err = ComputeFileSHA256(absPath)
	if err != nil {
		return "", "", fmt.Errorf("計算歸檔檔案 SHA-256 失敗：%w", err)
	}

	expected := strings.ToLower(strings.TrimSpace(rec.SHA256Hash))
	if expected == "" || subtle.ConstantTimeCompare([]byte(actualHash), []byte(expected)) != 1 {
		return "tampered", actualHash, nil
	}
	return "ok", actualHash, nil
}
