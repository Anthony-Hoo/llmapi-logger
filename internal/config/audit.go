package config

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// AuditWritePathUnified is the only capture write path. audit.write_path
// may still name it; the legacy path it used to select against was removed
// (doc/design/issue-59-stage3-write-path.md R.8).
const AuditWritePathUnified = "unified"

// auditWritePathLegacy is the removed value, recognised to say so.
const auditWritePathLegacy = "legacy"

// Audit capture defaults (design F.1 and H.3).
const (
	DefaultAuditCommitRetries     = 3
	MaxAuditCommitRetries         = 5
	DefaultAuditMemoryStageBytes  = 8 << 20
	DefaultAuditMemoryGlobalBytes = 256 << 20
	// MinAuditMemoryStageBytes keeps every chunk that leaves memory a whole
	// 1 MiB chunk.
	MinAuditMemoryStageBytes = 1 << 20
	// DefaultAuditStagingMaxBytes bounds the local staging directory.
	DefaultAuditStagingMaxBytes = 4 << 30
)

// AuditConfig is how the capture session writes an audit: bodies are kept
// in memory and an audit is written in at most four writer operations, plus
// one for each stage that spills to staging.
type AuditConfig struct {
	// WritePath is accepted when absent or "unified" and selects nothing; the
	// removed "legacy" is refused.
	WritePath string `yaml:"write_path"`
	// CommitRetries bounds the retries of the final write of the unified path.
	// The management UI can override it at run time.
	CommitRetries int                `yaml:"commit_retries"`
	Memory        AuditMemoryConfig  `yaml:"memory"`
	Staging       AuditStagingConfig `yaml:"staging"`
}

// AuditStagingConfig is the local staging of body content beyond the memory
// budget (design F.1). Dir is required; the start imports what a previous run
// left there before interrupted audits are recovered.
type AuditStagingConfig struct {
	Dir      string `yaml:"dir"`
	MaxBytes int64  `yaml:"max_bytes"`
}

// AuditMemoryConfig is the plaintext budget the capture session holds in memory,
// per stage and for the whole process.
type AuditMemoryConfig struct {
	StageBytes  int64 `yaml:"stage_bytes"`
	GlobalBytes int64 `yaml:"global_bytes"`
}

// DefaultAudit returns the audit section with every default filled.
func DefaultAudit() AuditConfig {
	return AuditConfig{
		WritePath:     AuditWritePathUnified,
		CommitRetries: DefaultAuditCommitRetries,
		Memory: AuditMemoryConfig{
			StageBytes:  DefaultAuditMemoryStageBytes,
			GlobalBytes: DefaultAuditMemoryGlobalBytes,
		},
		Staging: AuditStagingConfig{MaxBytes: DefaultAuditStagingMaxBytes},
	}
}

func validateAudit(audit AuditConfig, keyPath string) error {
	switch audit.WritePath {
	case "", AuditWritePathUnified:
	case auditWritePathLegacy:
		return errors.New("audit.write_path legacy was removed in this version: unified is the only write path; remove the key or set it to unified, and configure audit.staging.dir")
	default:
		return fmt.Errorf("audit.write_path must be unified (or absent), got %q", audit.WritePath)
	}
	if err := ValidateAuditCommitRetries(audit.CommitRetries); err != nil {
		return err
	}
	if audit.Memory.StageBytes < MinAuditMemoryStageBytes {
		return fmt.Errorf("audit.memory.stage_bytes must be at least %d, got %d", MinAuditMemoryStageBytes, audit.Memory.StageBytes)
	}
	if audit.Memory.StageBytes > audit.Memory.GlobalBytes {
		return fmt.Errorf("audit.memory.stage_bytes (%d) must not exceed audit.memory.global_bytes (%d)", audit.Memory.StageBytes, audit.Memory.GlobalBytes)
	}
	return validateAuditStaging(audit, keyPath)
}

// validateAuditStaging checks audit.staging: required, an absolute path, and apart from the key: not the key's directory, nor
// containing it or inside it, so that a volume holding staged ciphertext
// never holds the key that opens it.
func validateAuditStaging(audit AuditConfig, keyPath string) error {
	staging := audit.Staging
	if staging.MaxBytes <= 0 {
		return fmt.Errorf("audit.staging.max_bytes must be positive, got %d", staging.MaxBytes)
	}
	if staging.Dir == "" {
		return errors.New("audit.staging.dir is required: the capture session keeps body content beyond the memory budget there")
	}
	if !filepath.IsAbs(staging.Dir) {
		return fmt.Errorf("audit.staging.dir must be an absolute path, got %q", staging.Dir)
	}
	dir := filepath.Clean(staging.Dir)
	keyDir, err := filepath.Abs(filepath.Dir(keyPath))
	if err != nil {
		return fmt.Errorf("audit.staging.dir: resolve the key directory: %w", err)
	}
	keyFile, err := physicalKey(keyPath)
	if err != nil {
		return fmt.Errorf("audit.staging.dir: %w", err)
	}
	// The key file itself may be a link, so its real directory is checked too.
	if overlap(dir, keyDir) || overlap(physicalDir(dir), filepath.Dir(keyFile)) {
		return errors.New("audit.staging.dir must not be the directory of key_path, contain it or be inside it")
	}
	return nil
}

// overlap reports whether directories a and b are the same or one contains
// the other, either as written or where they really are once symbolic links
// are followed. It runs when the configuration is loaded: a link changed while
// the proxy runs is not seen.
func overlap(a, b string) bool {
	if within(a, b) || within(b, a) {
		return true
	}
	// a and b are cleaned directories, or results of physical: no ".." is
	// left that physical could refuse.
	a, b = physicalDir(a), physicalDir(b)
	return within(a, b) || within(b, a)
}

// physicalDir is physical for a directory the caller has cleaned, as the
// staging and archive openers use it; nothing is left that physical refuses.
func physicalDir(dir string) string {
	resolved, err := physical(dir)
	if err != nil {
		return filepath.Clean(dir)
	}
	return resolved
}

// physicalKey returns where key_path really is, as security.LoadOrCreateKey
// opens it: the path as written, not cleaned.
func physicalKey(keyPath string) (string, error) {
	resolved, err := physical(keyPath)
	if err != nil {
		return "", fmt.Errorf("key_path: %w", err)
	}
	return resolved, nil
}

// physical returns the absolute path with every symbolic link along it
// followed, the way the operating system resolves the path as written. On
// Unix a ".." goes up from where the link before it points, so the path is
// not cleaned first: it is made absolute textually and EvalSymlinks, which
// walks the components that way, resolves the deepest prefix that exists.
// Windows collapses ".." as text before it follows links, so there the path
// is cleaned first. The part that does not exist yet is appended as written,
// so a directory created later is compared by where it will be created; a
// link whose target does not exist yet is followed by its text. A ".." in
// that part cannot be resolved before the directories exist and is refused.
// When the path cannot be resolved otherwise it is returned as written,
// which the lexical check still covers.
func physical(path string) (string, error) {
	written, err := absolute(path)
	if err != nil {
		return filepath.Clean(path), nil
	}
	current, missing := written, ""
	// Each step either follows one dangling link or moves up one component;
	// the bound stops a loop of dangling links.
	for step := 0; step < 255; step++ {
		if resolved, err := filepath.EvalSymlinks(current); err == nil {
			if hasParentStep(missing) {
				return "", fmt.Errorf("%q has \"..\" after a directory that does not exist yet, so where it leads cannot be told; write it without \"..\"", path)
			}
			return filepath.Join(resolved, missing), nil
		}
		if info, err := os.Lstat(current); err == nil && info.Mode()&fs.ModeSymlink != 0 {
			target, err := os.Readlink(current)
			if err != nil {
				return filepath.Clean(written), nil
			}
			if !filepath.IsAbs(target) {
				// The link exists, so its directory does: resolve it before
				// joining, so that a ".." in the target is taken from the real
				// directory.
				parent, _, _ := splitLast(current)
				if resolved, err := filepath.EvalSymlinks(parent); err == nil {
					parent = resolved
				}
				target = parent + string(filepath.Separator) + target
			}
			current = target
			continue
		}
		parent, last, ok := splitLast(current)
		if !ok {
			return filepath.Clean(written), nil
		}
		if missing == "" {
			missing = last
		} else {
			missing = last + string(filepath.Separator) + missing
		}
		current = parent
	}
	return filepath.Clean(written), nil
}

// absolute makes path absolute without cleaning it on Unix (see physical).
func absolute(path string) (string, error) {
	if runtime.GOOS == "windows" {
		return filepath.Abs(path)
	}
	if filepath.IsAbs(path) {
		return path, nil
	}
	cwd, err := os.Getwd()
	if err != nil {
		return "", err
	}
	return cwd + string(filepath.Separator) + path, nil
}

// splitLast splits an absolute path into its parent and its last component
// as text, so a ".." stays a component. ok is false at the root.
func splitLast(path string) (parent, last string, ok bool) {
	volume := filepath.VolumeName(path)
	rest := path[len(volume):]
	end := len(rest)
	for end > 0 && os.IsPathSeparator(rest[end-1]) {
		end--
	}
	if end == 0 {
		return path, "", false
	}
	start := end
	for start > 0 && !os.IsPathSeparator(rest[start-1]) {
		start--
	}
	parent = rest[:start]
	for len(parent) > 1 && os.IsPathSeparator(parent[len(parent)-1]) {
		parent = parent[:len(parent)-1]
	}
	if parent == "" {
		parent = string(filepath.Separator)
	}
	return volume + parent, rest[start:end], true
}

// hasParentStep reports whether a relative path has a ".." component.
func hasParentStep(path string) bool {
	for _, part := range strings.FieldsFunc(path, func(r rune) bool { return r < 0x80 && os.IsPathSeparator(uint8(r)) }) {
		if part == ".." {
			return true
		}
	}
	return false
}

// within reports whether path is base or below it.
func within(path, base string) bool {
	relative, err := filepath.Rel(base, path)
	if err != nil {
		return false
	}
	return relative == "." || relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator))
}

// ValidateAuditCommitRetries checks the retry count of the final write, which
// the configuration file and the run-time settings share.
func ValidateAuditCommitRetries(retries int) error {
	if retries < 0 || retries > MaxAuditCommitRetries {
		return fmt.Errorf("audit.commit_retries must be between 0 and %d", MaxAuditCommitRetries)
	}
	return nil
}
