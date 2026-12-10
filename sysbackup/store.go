package sysbackup

import (
	"bufio"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	// DefaultBackupConfigDir holds root-owned recipient.json and backup.env.
	DefaultBackupConfigDir = "/etc/arkfile-backup"
	// DefaultRecipientPath is the default location of the public recipient config.
	DefaultRecipientPath = "/etc/arkfile-backup/recipient.json"
	// DefaultBackupEnvPath is the optional local configuration file for system backups.
	DefaultBackupEnvPath = "/etc/arkfile-backup/backup.env"
	// DefaultStateDir holds root-owned backup execution state.
	DefaultStateDir = "/var/lib/arkfile-backup"
	// DefaultStateFilePath records the most recent backup run status and digest.
	DefaultStateFilePath = "/var/lib/arkfile-backup/state.json"
	// DefaultLocalBackupDir holds encrypted .arksysbackup files and .sha256 sidecars.
	DefaultLocalBackupDir = "/var/backups/arkfile"
	// DefaultStagingBaseDir is the root-only tmpfs directory for snapshot staging.
	DefaultStagingBaseDir = "/run/arkfile-backup"
	// DefaultBackupGroupName is the dedicated Unix group granted 0750/0640 read access to /var/backups/arkfile for scp/sftp pulls.
	DefaultBackupGroupName = "arkfile-backup"

	// DefaultKeepCount is the default number of weekly archives retained locally.
	DefaultKeepCount = 3
	// DefaultMinFreeMB is the minimum free space in MiB that must remain on BACKUP_DIR after writing a backup.
	DefaultMinFreeMB uint64 = 512
	// DefaultMinFreePercent is the minimum free-space percentage that must remain on BACKUP_DIR after writing a backup.
	DefaultMinFreePercent = 10
	// minEstimatedSnapshotBytes is the 64 MiB floor used during preflight space estimation.
	minEstimatedSnapshotBytes uint64 = 64 * 1024 * 1024

	archiveFilePrefix = "arkfile-backup-"
	archiveFileSuffix = ".arksysbackup"
)

// FilesystemSpace reports total and unprivileged-available bytes for a filesystem.
type FilesystemSpace struct {
	TotalBytes     uint64
	AvailableBytes uint64
}

// StatfsFunc queries filesystem capacity for a directory; replaceable in unit tests.
var StatfsFunc = queryFilesystemSpaceNative

// LocalBackupSettings holds resolved configuration for server-local system backups.
type LocalBackupSettings struct {
	BackupDir          string
	KeepCount          int
	MinFreeMB          uint64
	MinFreePercent     int
	IncludeInternalTLS bool
	BackupGroupName    string
}

// DefaultLocalBackupSettings returns the default local backup settings.
func DefaultLocalBackupSettings() LocalBackupSettings {
	return LocalBackupSettings{
		BackupDir:          DefaultLocalBackupDir,
		KeepCount:          DefaultKeepCount,
		MinFreeMB:          DefaultMinFreeMB,
		MinFreePercent:     DefaultMinFreePercent,
		IncludeInternalTLS: true,
		BackupGroupName:    DefaultBackupGroupName,
	}
}

// LoadLocalBackupSettings loads optional overrides from /etc/arkfile-backup/backup.env (missing file is normal and returns defaults).
func LoadLocalBackupSettings(envPath string) (LocalBackupSettings, error) {
	cfg := DefaultLocalBackupSettings()
	if envPath == "" {
		return cfg, nil
	}
	f, err := os.Open(envPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return cfg, nil
		}
		return cfg, fmt.Errorf("failed to open %s: %w", envPath, err)
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	lineNum := 0
	for scanner.Scan() {
		lineNum++
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.SplitN(line, "=", 2)
		if len(parts) != 2 {
			return cfg, fmt.Errorf("%s:%d: invalid KEY=VALUE line", envPath, lineNum)
		}
		key := strings.TrimSpace(parts[0])
		val := strings.Trim(strings.TrimSpace(parts[1]), `"'`)
		switch key {
		case "BACKUP_DIR":
			if val == "" || !filepath.IsAbs(val) {
				return cfg, fmt.Errorf("%s:%d: BACKUP_DIR must be an absolute path", envPath, lineNum)
			}
			cfg.BackupDir = filepath.Clean(val)
		case "BACKUP_KEEP_COUNT":
			n, err := strconv.Atoi(val)
			if err != nil || n < 1 || n > 500 {
				return cfg, fmt.Errorf("%s:%d: BACKUP_KEEP_COUNT must be an integer between 1 and 500", envPath, lineNum)
			}
			cfg.KeepCount = n
		case "BACKUP_MIN_FREE_MB":
			n, err := strconv.ParseUint(val, 10, 64)
			if err != nil {
				return cfg, fmt.Errorf("%s:%d: invalid BACKUP_MIN_FREE_MB", envPath, lineNum)
			}
			cfg.MinFreeMB = n
		case "BACKUP_MIN_FREE_PERCENT":
			n, err := strconv.Atoi(val)
			if err != nil || n < 0 || n > 95 {
				return cfg, fmt.Errorf("%s:%d: BACKUP_MIN_FREE_PERCENT must be between 0 and 95", envPath, lineNum)
			}
			cfg.MinFreePercent = n
		case "BACKUP_INCLUDE_INTERNAL_TLS":
			switch strings.ToLower(val) {
			case "true", "1", "yes":
				cfg.IncludeInternalTLS = true
			case "false", "0", "no":
				cfg.IncludeInternalTLS = false
			default:
				return cfg, fmt.Errorf("%s:%d: BACKUP_INCLUDE_INTERNAL_TLS must be true or false", envPath, lineNum)
			}
		case "BACKUP_GROUP":
			if val != "" {
				cfg.BackupGroupName = val
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return cfg, err
	}
	return cfg, nil
}

// EstimateSnapshotBytes estimates the raw snapshot footprint from the live database and config directories, applying a 64 MiB safety floor.
func EstimateSnapshotBytes(paths ...string) uint64 {
	var total uint64
	for _, root := range paths {
		if root == "" {
			continue
		}
		_ = filepath.WalkDir(root, func(_ string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return nil
			}
			if info, ierr := d.Info(); ierr == nil && info.Mode().IsRegular() && info.Size() > 0 {
				total += uint64(info.Size())
			}
			return nil
		})
	}
	if total < minEstimatedSnapshotBytes {
		return minEstimatedSnapshotBytes
	}
	return total
}

// PreflightDiskSpace checks that stagingDir has at least 2x estimatedBytes free and backupDir retains at least minFreeMB and minFreePercent after writing estimatedBytes.
func PreflightDiskSpace(stagingDir, backupDir string, estimatedBytes uint64, minFreeMB uint64, minFreePercent int) error {
	if estimatedBytes < minEstimatedSnapshotBytes {
		estimatedBytes = minEstimatedSnapshotBytes
	}

	stageSpace, err := StatfsFunc(stagingDir)
	if err != nil {
		return fmt.Errorf("staging directory space check failed (%s): %w", stagingDir, err)
	}
	requiredStage := estimatedBytes * 2
	if stageSpace.AvailableBytes < requiredStage {
		return fmt.Errorf("insufficient free space in staging tmpfs %s: have %d MiB available, need at least %d MiB (2x estimated snapshot)",
			stagingDir, stageSpace.AvailableBytes/(1024*1024), requiredStage/(1024*1024))
	}

	destSpace, err := StatfsFunc(backupDir)
	if err != nil {
		return fmt.Errorf("backup directory space check failed (%s): %w", backupDir, err)
	}
	if destSpace.AvailableBytes <= estimatedBytes {
		return fmt.Errorf("insufficient free space in %s: have %d MiB available, estimated backup size is %d MiB",
			backupDir, destSpace.AvailableBytes/(1024*1024), estimatedBytes/(1024*1024))
	}

	remaining := destSpace.AvailableBytes - estimatedBytes
	minFreeBytes := minFreeMB * 1024 * 1024
	if remaining < minFreeBytes {
		return fmt.Errorf("insufficient free space in %s: writing backup (~%d MiB) would leave %d MiB free, below required minimum %d MiB",
			backupDir, estimatedBytes/(1024*1024), remaining/(1024*1024), minFreeMB)
	}
	if minFreePercent > 0 && destSpace.TotalBytes > 0 {
		// Compare using 64-bit safe fraction: remaining / TotalBytes < minFreePercent / 100
		minPctBytes := (destSpace.TotalBytes / 100) * uint64(minFreePercent)
		if remaining < minPctBytes {
			actualPct := (remaining * 100) / destSpace.TotalBytes
			return fmt.Errorf("insufficient free space in %s: writing backup would leave %d%% free, below required %d%%",
				backupDir, actualPct, minFreePercent)
		}
	}
	return nil
}

// SanitizeDomainLabel normalizes an Arkfile domain into a safe ASCII filename label.
func SanitizeDomainLabel(domain string) string {
	domain = strings.ToLower(strings.TrimSpace(domain))
	if domain == "" {
		return "local"
	}
	var b strings.Builder
	for i := 0; i < len(domain); i++ {
		c := domain[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-' {
			b.WriteByte(c)
		} else {
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), ".-")
	if out == "" {
		return "local"
	}
	if len(out) > 80 {
		out = out[:80]
	}
	return out
}

// FormatArchiveFilename constructs the canonical backup archive filename:
// arkfile-backup-<domain>-<YYYYMMDD-HHMMSSZ>.arksysbackup
func FormatArchiveFilename(domain string, ts time.Time) string {
	t := ts.UTC()
	return fmt.Sprintf("%s%s-%s%s", archiveFilePrefix, SanitizeDomainLabel(domain), t.Format("20060102-150405Z"), archiveFileSuffix)
}

// ArchiveWriteResult reports the final path, size, and SHA-256 of an atomically written archive.
type ArchiveWriteResult struct {
	ArchivePath string
	SidecarPath string
	Filename    string
	SizeBytes   int64
	SHA256Hex   string
}

// WriteArchiveAtomic streams an archive into a hidden temporary file in backupDir, fsyncs it,
// sets mode 0640 (and root:groupGID when running as root), atomically renames it into place,
// and atomically writes the matching .sha256 sidecar file.
func WriteArchiveAtomic(backupDir, filename string, groupGID int, writeFn func(w io.Writer) error) (ArchiveWriteResult, error) {
	var res ArchiveWriteResult
	if filepath.Base(filename) != filename || !strings.HasSuffix(filename, archiveFileSuffix) {
		return res, fmt.Errorf("invalid archive filename %q", filename)
	}
	if err := os.MkdirAll(backupDir, 0750); err != nil {
		return res, fmt.Errorf("failed to create backup directory %s: %w", backupDir, err)
	}
	if os.Geteuid() == 0 && groupGID >= 0 {
		_ = os.Chown(backupDir, 0, groupGID)
		_ = os.Chmod(backupDir, 0750)
	}

	var rnd [8]byte
	_, _ = rand.Read(rnd[:])
	tmpArchive := filepath.Join(backupDir, fmt.Sprintf(".%s.tmp.%x", filename, rnd[:]))
	finalArchive := filepath.Join(backupDir, filename)

	f, err := os.OpenFile(tmpArchive, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return res, fmt.Errorf("failed creating temp backup file: %w", err)
	}

	hasher := sha256.New()
	cw := &countingWriter{w: io.MultiWriter(f, hasher)}
	if err := writeFn(cw); err != nil {
		f.Close()
		_ = os.Remove(tmpArchive)
		return res, err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		_ = os.Remove(tmpArchive)
		return res, fmt.Errorf("failed syncing temp backup file: %w", err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpArchive)
		return res, err
	}
	if os.Geteuid() == 0 && groupGID >= 0 {
		if err := os.Chown(tmpArchive, 0, groupGID); err != nil {
			_ = os.Remove(tmpArchive)
			return res, fmt.Errorf("failed setting group ownership on backup archive: %w", err)
		}
	}
	if err := os.Chmod(tmpArchive, 0640); err != nil {
		_ = os.Remove(tmpArchive)
		return res, err
	}
	if err := os.Rename(tmpArchive, finalArchive); err != nil {
		_ = os.Remove(tmpArchive)
		return res, fmt.Errorf("failed renaming backup archive into place: %w", err)
	}

	digestHex := hex.EncodeToString(hasher.Sum(nil))
	sidecarName := filename + ".sha256"
	tmpSidecar := filepath.Join(backupDir, fmt.Sprintf(".%s.tmp.%x", sidecarName, rnd[:]))
	finalSidecar := filepath.Join(backupDir, sidecarName)
	sidecarLine := fmt.Sprintf("%s  %s\n", digestHex, filename)

	sf, err := os.OpenFile(tmpSidecar, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return res, fmt.Errorf("failed creating sha256 sidecar: %w", err)
	}
	if _, err := sf.WriteString(sidecarLine); err != nil {
		sf.Close()
		_ = os.Remove(tmpSidecar)
		return res, err
	}
	_ = sf.Sync()
	_ = sf.Close()
	if os.Geteuid() == 0 && groupGID >= 0 {
		_ = os.Chown(tmpSidecar, 0, groupGID)
	}
	_ = os.Chmod(tmpSidecar, 0640)
	if err := os.Rename(tmpSidecar, finalSidecar); err != nil {
		_ = os.Remove(tmpSidecar)
		return res, fmt.Errorf("failed renaming sha256 sidecar into place: %w", err)
	}

	if dirFD, derr := os.Open(backupDir); derr == nil {
		_ = dirFD.Sync()
		_ = dirFD.Close()
	}

	return ArchiveWriteResult{
		ArchivePath: finalArchive,
		SidecarPath: finalSidecar,
		Filename:    filename,
		SizeBytes:   cw.n,
		SHA256Hex:   digestHex,
	}, nil
}

type countingWriter struct {
	w io.Writer
	n int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

// LocalArchiveEntry describes one stored .arksysbackup file in BACKUP_DIR.
type LocalArchiveEntry struct {
	Filename      string    `json:"filename"`
	Path          string    `json:"path"`
	SizeBytes     int64     `json:"size_bytes"`
	ModTimeUTC    time.Time `json:"mod_time_utc"`
	SortTimestamp string    `json:"sort_timestamp"`
	HasSidecar    bool      `json:"has_sidecar"`
}

// ListLocalArchives lists completed .arksysbackup files in backupDir sorted newest-first.
func ListLocalArchives(backupDir string) ([]LocalArchiveEntry, error) {
	entries, err := os.ReadDir(backupDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}

	var archives []LocalArchiveEntry
	for _, d := range entries {
		name := d.Name()
		if d.IsDir() || strings.HasPrefix(name, ".") {
			continue
		}
		if !strings.HasPrefix(name, archiveFilePrefix) || !strings.HasSuffix(name, archiveFileSuffix) {
			continue
		}
		info, ierr := d.Info()
		if ierr != nil || !info.Mode().IsRegular() || info.Size() <= 0 {
			continue
		}
		fullPath := filepath.Join(backupDir, name)
		_, sidecarErr := os.Stat(fullPath + ".sha256")
		archives = append(archives, LocalArchiveEntry{
			Filename:      name,
			Path:          fullPath,
			SizeBytes:     info.Size(),
			ModTimeUTC:    info.ModTime().UTC(),
			SortTimestamp: extractFilenameTimestamp(name, info.ModTime().UTC()),
			HasSidecar:    sidecarErr == nil,
		})
	}

	sort.Slice(archives, func(i, j int) bool {
		if archives[i].SortTimestamp != archives[j].SortTimestamp {
			return archives[i].SortTimestamp > archives[j].SortTimestamp
		}
		return archives[i].Filename > archives[j].Filename
	})
	return archives, nil
}

func extractFilenameTimestamp(name string, fallback time.Time) string {
	trimmed := strings.TrimSuffix(name, archiveFileSuffix)
	if len(trimmed) >= 16 {
		cand := trimmed[len(trimmed)-16:]
		if _, err := time.Parse("20060102-150405Z", cand); err == nil {
			return cand
		}
	}
	return fallback.Format("20060102-150405Z")
}

// PruneOldArchives retains the keepCount newest .arksysbackup archives in backupDir and removes older archive + .sha256 pairs.
func PruneOldArchives(backupDir string, keepCount int) ([]string, error) {
	if keepCount < 1 {
		return nil, fmt.Errorf("keepCount must be at least 1 (got %d)", keepCount)
	}
	archives, err := ListLocalArchives(backupDir)
	if err != nil {
		return nil, err
	}
	if len(archives) <= keepCount {
		return nil, nil
	}

	var removed []string
	for _, old := range archives[keepCount:] {
		if err := os.Remove(old.Path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return removed, fmt.Errorf("failed pruning old backup %s: %w", old.Path, err)
		}
		_ = os.Remove(old.Path + ".sha256")
		removed = append(removed, old.Filename)
	}
	return removed, nil
}

// BackupRunState records the outcome of the most recent backup run in /var/lib/arkfile-backup/state.json.
type BackupRunState struct {
	LastAttemptUTC      string `json:"last_attempt_utc"`
	LastSuccessUTC      string `json:"last_success_utc,omitempty"`
	LastStatus          string `json:"last_status"`
	LastError           string `json:"last_error,omitempty"`
	LastArchiveFilename string `json:"last_archive_filename,omitempty"`
	LastArchiveSHA256   string `json:"last_archive_sha256,omitempty"`
	LastArchiveBytes    int64  `json:"last_archive_bytes,omitempty"`
	LastRqliteRaftIndex uint64 `json:"last_rqlite_raft_index,omitempty"`
	RecipientShortFP    string `json:"recipient_short_fingerprint,omitempty"`
}

// LoadBackupRunState loads state.json if present (returns zero value when absent).
func LoadBackupRunState(statePath string) (BackupRunState, error) {
	var st BackupRunState
	raw, err := os.ReadFile(statePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return st, nil
		}
		return st, err
	}
	if err := json.Unmarshal(raw, &st); err != nil {
		return st, err
	}
	return st, nil
}

// SaveBackupRunState atomically writes state.json with 0600 permissions.
func SaveBackupRunState(statePath string, st BackupRunState) error {
	dir := filepath.Dir(statePath)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	var rnd [8]byte
	_, _ = rand.Read(rnd[:])
	tmp := filepath.Join(dir, fmt.Sprintf(".state.json.tmp.%x", rnd[:]))
	if err := os.WriteFile(tmp, raw, 0600); err != nil {
		return err
	}
	if err := os.Rename(tmp, statePath); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}
