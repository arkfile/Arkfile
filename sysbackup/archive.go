package sysbackup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	// ManifestFormatVersion is the schema version of manifest.json inside .arksysbackup archives.
	ManifestFormatVersion = 1
	// SQLiteHeaderMagic is the mandatory 16-byte prefix of every SQLite 3 database file.
	SQLiteHeaderMagic = "SQLite format 3\x00"

	manifestTarEntryName = "manifest.json"
	sqliteTarEntryName   = "rqlite.sqlite"
	filesTarPrefix       = "files/"

	maxManifestBytes   = 1 * 1024 * 1024          // 1 MiB cap on manifest.json
	maxConfigFileBytes = 16 * 1024 * 1024         // 16 MiB cap per secret/config file
	maxSQLiteBytes     = 64 * 1024 * 1024 * 1024  // 64 GiB cap on rqlite.sqlite
)

// PermittedPathSpec describes one whitelisted host file permitted inside a system backup archive.
type PermittedPathSpec struct {
	ArchiveRelPath string
	Mandatory      bool
	ExpectedMode   uint32
	Owner          string
	Group          string
	IsInternalTLS  bool
}

var permittedArchivePaths = []PermittedPathSpec{
	{ArchiveRelPath: "opt/arkfile/etc/secrets.env", Mandatory: true, ExpectedMode: 0640, Owner: "arkfile", Group: "arkfile"},
	{ArchiveRelPath: "opt/arkfile/etc/keys/user-secret-master.bin", Mandatory: true, ExpectedMode: 0400, Owner: "arkfile", Group: "arkfile"},
	{ArchiveRelPath: "opt/arkfile/etc/rqlite-auth.json", Mandatory: true, ExpectedMode: 0640, Owner: "arkfile", Group: "arkfile"},
	{ArchiveRelPath: "opt/arkfile/etc/seaweedfs-s3.json", Mandatory: false, ExpectedMode: 0640, Owner: "arkfile", Group: "arkfile"},
	{ArchiveRelPath: "opt/arkfile/etc/deployed-version", Mandatory: false, ExpectedMode: 0644, Owner: "arkfile", Group: "arkfile"},
	{ArchiveRelPath: "var/lib/caddy/caddy-env", Mandatory: false, ExpectedMode: 0600, Owner: "caddy", Group: "caddy"},
	{ArchiveRelPath: "etc/caddy/Caddyfile", Mandatory: false, ExpectedMode: 0644, Owner: "root", Group: "root"},
	{ArchiveRelPath: "etc/arkfile-backup/recipient.json", Mandatory: false, ExpectedMode: 0600, Owner: "root", Group: "root"},
	{ArchiveRelPath: "etc/arkfile-backup/backup.env", Mandatory: false, ExpectedMode: 0600, Owner: "root", Group: "root"},
	{ArchiveRelPath: "etc/arkfile-backup/targets.env", Mandatory: false, ExpectedMode: 0600, Owner: "root", Group: "root"},

	// Internal TLS material under /opt/arkfile/etc/keys/tls/
	{ArchiveRelPath: "opt/arkfile/etc/keys/tls/metadata.json", Mandatory: false, ExpectedMode: 0644, Owner: "arkfile", Group: "arkfile", IsInternalTLS: true},
	{ArchiveRelPath: "opt/arkfile/etc/keys/tls/ca/ca.crt", Mandatory: false, ExpectedMode: 0644, Owner: "arkfile", Group: "arkfile", IsInternalTLS: true},
	{ArchiveRelPath: "opt/arkfile/etc/keys/tls/ca/ca.key", Mandatory: false, ExpectedMode: 0600, Owner: "arkfile", Group: "arkfile", IsInternalTLS: true},
	{ArchiveRelPath: "opt/arkfile/etc/keys/tls/ca/ca.srl", Mandatory: false, ExpectedMode: 0600, Owner: "arkfile", Group: "arkfile", IsInternalTLS: true},
	{ArchiveRelPath: "opt/arkfile/etc/keys/tls/arkfile/server.key", Mandatory: false, ExpectedMode: 0600, Owner: "arkfile", Group: "arkfile", IsInternalTLS: true},
	{ArchiveRelPath: "opt/arkfile/etc/keys/tls/arkfile/server.crt", Mandatory: false, ExpectedMode: 0644, Owner: "arkfile", Group: "arkfile", IsInternalTLS: true},
	{ArchiveRelPath: "opt/arkfile/etc/keys/tls/arkfile/server-bundle.crt", Mandatory: false, ExpectedMode: 0644, Owner: "arkfile", Group: "arkfile", IsInternalTLS: true},
	{ArchiveRelPath: "opt/arkfile/etc/keys/tls/rqlite/server.key", Mandatory: false, ExpectedMode: 0600, Owner: "arkfile", Group: "arkfile", IsInternalTLS: true},
	{ArchiveRelPath: "opt/arkfile/etc/keys/tls/rqlite/server.crt", Mandatory: false, ExpectedMode: 0644, Owner: "arkfile", Group: "arkfile", IsInternalTLS: true},
	{ArchiveRelPath: "opt/arkfile/etc/keys/tls/rqlite/server-bundle.crt", Mandatory: false, ExpectedMode: 0644, Owner: "arkfile", Group: "arkfile", IsInternalTLS: true},
	{ArchiveRelPath: "opt/arkfile/etc/keys/tls/seaweedfs/server.key", Mandatory: false, ExpectedMode: 0600, Owner: "arkfile", Group: "arkfile", IsInternalTLS: true},
	{ArchiveRelPath: "opt/arkfile/etc/keys/tls/seaweedfs/server.crt", Mandatory: false, ExpectedMode: 0644, Owner: "arkfile", Group: "arkfile", IsInternalTLS: true},
	{ArchiveRelPath: "opt/arkfile/etc/keys/tls/seaweedfs/server-bundle.crt", Mandatory: false, ExpectedMode: 0644, Owner: "arkfile", Group: "arkfile", IsInternalTLS: true},
}

var permittedPathIndex map[string]PermittedPathSpec

func init() {
	permittedPathIndex = make(map[string]PermittedPathSpec, len(permittedArchivePaths))
	for _, spec := range permittedArchivePaths {
		permittedPathIndex[spec.ArchiveRelPath] = spec
	}
}

// PermittedSpecs returns a copy of all whitelisted archive file specifications.
func PermittedSpecs() []PermittedPathSpec {
	out := make([]PermittedPathSpec, len(permittedArchivePaths))
	copy(out, permittedArchivePaths)
	return out
}

// LookupPermittedPath checks whether rel is an exact, clean whitelisted archive relative path.
func LookupPermittedPath(rel string) (PermittedPathSpec, bool) {
	if rel == "" || strings.HasPrefix(rel, "/") || strings.Contains(rel, "\\") || strings.Contains(rel, "..") {
		return PermittedPathSpec{}, false
	}
	if path.Clean(rel) != rel {
		return PermittedPathSpec{}, false
	}
	spec, ok := permittedPathIndex[rel]
	return spec, ok
}

// HostPathsConfig maps canonical archive relative paths to concrete filesystem paths on the host.
type HostPathsConfig struct {
	BaseDir            string
	BackupConfigDir    string
	CaddyEnvPath       string
	CaddyfilePath      string
	IncludeInternalTLS bool
}

// DefaultHostPathsConfig returns the standard production/local Arkfile host paths.
func DefaultHostPathsConfig() HostPathsConfig {
	return HostPathsConfig{
		BaseDir:            "/opt/arkfile",
		BackupConfigDir:    "/etc/arkfile-backup",
		CaddyEnvPath:       "/var/lib/caddy/caddy-env",
		CaddyfilePath:      "/etc/caddy/Caddyfile",
		IncludeInternalTLS: true,
	}
}

// ResolveHostPath maps a canonical archive relative path to its host filesystem path under cfg.
func (cfg HostPathsConfig) ResolveHostPath(archiveRel string) (string, error) {
	if _, ok := LookupPermittedPath(archiveRel); !ok {
		return "", fmt.Errorf("archive path %q is not in the permitted restore whitelist", archiveRel)
	}
	baseDir := cfg.BaseDir
	if baseDir == "" {
		baseDir = "/opt/arkfile"
	}
	backupCfgDir := cfg.BackupConfigDir
	if backupCfgDir == "" {
		backupCfgDir = "/etc/arkfile-backup"
	}
	caddyEnv := cfg.CaddyEnvPath
	if caddyEnv == "" {
		caddyEnv = "/var/lib/caddy/caddy-env"
	}
	caddyfile := cfg.CaddyfilePath
	if caddyfile == "" {
		caddyfile = "/etc/caddy/Caddyfile"
	}

	switch {
	case strings.HasPrefix(archiveRel, "opt/arkfile/"):
		sub := strings.TrimPrefix(archiveRel, "opt/arkfile/")
		return filepath.Join(baseDir, filepath.FromSlash(sub)), nil
	case strings.HasPrefix(archiveRel, "etc/arkfile-backup/"):
		sub := strings.TrimPrefix(archiveRel, "etc/arkfile-backup/")
		return filepath.Join(backupCfgDir, filepath.FromSlash(sub)), nil
	case archiveRel == "var/lib/caddy/caddy-env":
		return caddyEnv, nil
	case archiveRel == "etc/caddy/Caddyfile":
		return caddyfile, nil
	default:
		return "", fmt.Errorf("unhandled archive path %q", archiveRel)
	}
}

// TableRowCounts records core table row counts captured in rqlite.sqlite at backup time.
type TableRowCounts struct {
	Users                int64 `json:"users"`
	FileMetadata         int64 `json:"file_metadata"`
	FileStorageLocations int64 `json:"file_storage_locations"`
	FileShareKeys        int64 `json:"file_share_keys"`
	SystemKeys           int64 `json:"system_keys"`
	StorageProviders     int64 `json:"storage_providers"`
}

// ManifestFileEntry records metadata and SHA-256 integrity information for one backed-up file.
type ManifestFileEntry struct {
	ArchiveRelPath string `json:"archive_rel_path"`
	ModeOctal      string `json:"mode_octal"`
	Owner          string `json:"owner"`
	Group          string `json:"group"`
	SizeBytes      int64  `json:"size_bytes"`
	SHA256Hex      string `json:"sha256"`
}

// Manifest is serialized as manifest.json at the root of every decrypted backup bundle.
type Manifest struct {
	FormatVersion      int                 `json:"format_version"`
	CreatedAtUTC       string              `json:"created_at_utc"`
	ArkfileDomain      string              `json:"arkfile_domain"`
	DeployedVersion    string              `json:"deployed_version"`
	BinaryVersion      string              `json:"binary_version"`
	RqliteRaftIndex    uint64              `json:"rqlite_raft_index"`
	RecipientShortFP   string              `json:"recipient_short_fingerprint"`
	SQLiteSizeBytes    int64               `json:"sqlite_size_bytes"`
	SQLiteSHA256Hex    string              `json:"sqlite_sha256"`
	RowCounts          TableRowCounts      `json:"row_counts"`
	Files              []ManifestFileEntry `json:"files"`
}

// StagedHostFile represents one host file ready to be packed into a backup tar.gz stream.
type StagedHostFile struct {
	Spec       PermittedPathSpec
	SourcePath string
	SizeBytes  int64
	SHA256Hex  string
}

// CollectHostFiles inspects host files according to HostPathsConfig, hashes them, and ensures all mandatory files exist.
func CollectHostFiles(cfg HostPathsConfig) ([]StagedHostFile, error) {
	var collected []StagedHostFile
	for _, spec := range permittedArchivePaths {
		if spec.IsInternalTLS && !cfg.IncludeInternalTLS {
			continue
		}
		hostPath, err := cfg.ResolveHostPath(spec.ArchiveRelPath)
		if err != nil {
			return nil, err
		}
		info, err := os.Lstat(hostPath)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				if spec.Mandatory {
					return nil, fmt.Errorf("mandatory secret/config file is missing: %s", hostPath)
				}
				continue
			}
			return nil, fmt.Errorf("failed to stat %s: %w", hostPath, err)
		}
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("refusing non-regular file %s (mode %s)", hostPath, info.Mode())
		}
		if info.Size() > maxConfigFileBytes {
			return nil, fmt.Errorf("file %s exceeds max backup config file size (%d bytes)", hostPath, info.Size())
		}
		digest, size, err := hashFileSHA256(hostPath)
		if err != nil {
			return nil, fmt.Errorf("failed to hash %s: %w", hostPath, err)
		}
		collected = append(collected, StagedHostFile{
			Spec:       spec,
			SourcePath: hostPath,
			SizeBytes:  size,
			SHA256Hex:  digest,
		})
	}
	sort.Slice(collected, func(i, j int) bool {
		return collected[i].Spec.ArchiveRelPath < collected[j].Spec.ArchiveRelPath
	})
	return collected, nil
}

// ValidateSQLiteFileHeader checks that path is a regular file beginning with the 16-byte SQLite 3 magic header.
func ValidateSQLiteFileHeader(sqlitePath string) (string, int64, error) {
	f, err := os.Open(sqlitePath)
	if err != nil {
		return "", 0, fmt.Errorf("failed to open SQLite snapshot: %w", err)
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return "", 0, err
	}
	if !info.Mode().IsRegular() {
		return "", 0, fmt.Errorf("SQLite snapshot %s is not a regular file", sqlitePath)
	}
	if info.Size() < 100 {
		return "", 0, fmt.Errorf("SQLite snapshot %s is too small (%d bytes)", sqlitePath, info.Size())
	}

	var hdr [16]byte
	if _, err := io.ReadFull(f, hdr[:]); err != nil {
		return "", 0, fmt.Errorf("failed reading SQLite header: %w", err)
	}
	if string(hdr[:]) != SQLiteHeaderMagic {
		return "", 0, errors.New("invalid SQLite snapshot header (missing 'SQLite format 3')")
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return "", 0, err
	}
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

func hashFileSHA256(filePath string) (string, int64, error) {
	f, err := os.Open(filePath)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

// BundleInput supplies the verified snapshot and staged host files to pack into a backup archive.
type BundleInput struct {
	SQLitePath       string
	Files            []StagedHostFile
	ArkfileDomain    string
	DeployedVersion  string
	BinaryVersion    string
	RqliteRaftIndex  uint64
	RecipientShortFP string
	RowCounts        TableRowCounts
	CreatedAtUTC     time.Time
}

// BuildPlaintextBundleTarGz writes a deterministic tar.gz backup stream (manifest.json, rqlite.sqlite, files/*) to w.
func BuildPlaintextBundleTarGz(w io.Writer, in BundleInput) (*Manifest, error) {
	sqliteDigest, sqliteSize, err := ValidateSQLiteFileHeader(in.SQLitePath)
	if err != nil {
		return nil, err
	}

	created := in.CreatedAtUTC.UTC()
	if created.IsZero() {
		created = time.Now().UTC()
	}

	filesCopy := make([]StagedHostFile, len(in.Files))
	copy(filesCopy, in.Files)
	sort.Slice(filesCopy, func(i, j int) bool {
		return filesCopy[i].Spec.ArchiveRelPath < filesCopy[j].Spec.ArchiveRelPath
	})

	mandatorySeen := make(map[string]bool)
	manifestEntries := make([]ManifestFileEntry, 0, len(filesCopy))
	for _, item := range filesCopy {
		spec, ok := LookupPermittedPath(item.Spec.ArchiveRelPath)
		if !ok {
			return nil, fmt.Errorf("cannot pack non-whitelisted path %q", item.Spec.ArchiveRelPath)
		}
		if spec.Mandatory {
			mandatorySeen[spec.ArchiveRelPath] = true
		}
		manifestEntries = append(manifestEntries, ManifestFileEntry{
			ArchiveRelPath: spec.ArchiveRelPath,
			ModeOctal:      fmt.Sprintf("%04o", spec.ExpectedMode),
			Owner:          spec.Owner,
			Group:          spec.Group,
			SizeBytes:      item.SizeBytes,
			SHA256Hex:      item.SHA256Hex,
		})
	}
	for _, spec := range permittedArchivePaths {
		if spec.Mandatory && !mandatorySeen[spec.ArchiveRelPath] {
			return nil, fmt.Errorf("cannot build backup archive without mandatory file %s", spec.ArchiveRelPath)
		}
	}

	manifest := &Manifest{
		FormatVersion:    ManifestFormatVersion,
		CreatedAtUTC:     created.Format(time.RFC3339),
		ArkfileDomain:    in.ArkfileDomain,
		DeployedVersion:  in.DeployedVersion,
		BinaryVersion:    in.BinaryVersion,
		RqliteRaftIndex:  in.RqliteRaftIndex,
		RecipientShortFP: in.RecipientShortFP,
		SQLiteSizeBytes:  sqliteSize,
		SQLiteSHA256Hex:  sqliteDigest,
		RowCounts:        in.RowCounts,
		Files:            manifestEntries,
	}

	manifestBytes, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return nil, err
	}
	manifestBytes = append(manifestBytes, '\n')

	gzw, err := gzip.NewWriterLevel(w, gzip.BestSpeed)
	if err != nil {
		return nil, err
	}
	tw := tar.NewWriter(gzw)

	if err := writeTarBytes(tw, manifestTarEntryName, manifestBytes, 0600, created); err != nil {
		tw.Close()
		gzw.Close()
		return nil, err
	}
	if err := writeTarFileVerified(tw, sqliteTarEntryName, in.SQLitePath, sqliteSize, sqliteDigest, 0600, created); err != nil {
		tw.Close()
		gzw.Close()
		return nil, err
	}
	for _, item := range filesCopy {
		entryName := filesTarPrefix + item.Spec.ArchiveRelPath
		if err := writeTarFileVerified(tw, entryName, item.SourcePath, item.SizeBytes, item.SHA256Hex, int64(item.Spec.ExpectedMode), created); err != nil {
			tw.Close()
			gzw.Close()
			return nil, err
		}
	}

	if err := tw.Close(); err != nil {
		gzw.Close()
		return nil, err
	}
	if err := gzw.Close(); err != nil {
		return nil, err
	}
	return manifest, nil
}

func writeTarBytes(tw *tar.Writer, name string, data []byte, mode int64, modTime time.Time) error {
	hdr := &tar.Header{
		Name:     name,
		Typeflag: tar.TypeReg,
		Mode:     mode,
		Size:     int64(len(data)),
		ModTime:  modTime,
		Format:   tar.FormatPAX,
	}
	if err := tw.WriteHeader(hdr); err != nil {
		return err
	}
	_, err := tw.Write(data)
	return err
}

func writeTarFileVerified(tw *tar.Writer, entryName, srcPath string, expectedSize int64, expectedSHA256 string, mode int64, modTime time.Time) error {
	f, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer f.Close()

	hdr := &tar.Header{
		Name:     entryName,
		Typeflag: tar.TypeReg,
		Mode:     mode,
		Size:     expectedSize,
		ModTime:  modTime,
		Format:   tar.FormatPAX,
	}
	if err := tw.WriteHeader(hdr); err != nil {
		return err
	}

	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(tw, h), io.LimitReader(f, expectedSize+1))
	if err != nil {
		return fmt.Errorf("failed streaming %s into tar: %w", srcPath, err)
	}
	if n != expectedSize {
		return fmt.Errorf("file %s changed size while building backup (expected %d, read %d)", srcPath, expectedSize, n)
	}
	actualSHA := hex.EncodeToString(h.Sum(nil))
	if actualSHA != expectedSHA256 {
		return fmt.Errorf("file %s changed content while building backup", srcPath)
	}
	return nil
}

// CreateEncryptedArchive streams BuildPlaintextBundleTarGz directly into EncryptStream without writing an unencrypted tar file to disk.
func CreateEncryptedArchive(w io.Writer, in BundleInput, recipient *RecipientConfig, chunkSize uint32) (*Manifest, error) {
	pr, pw := io.Pipe()
	type buildResult struct {
		manifest *Manifest
		err      error
	}
	ch := make(chan buildResult, 1)
	go func() {
		m, err := BuildPlaintextBundleTarGz(pw, in)
		if err != nil {
			_ = pw.CloseWithError(err)
			ch <- buildResult{err: err}
			return
		}
		_ = pw.Close()
		ch <- buildResult{manifest: m}
	}()

	encErr := EncryptStream(pr, w, recipient, chunkSize)
	if encErr != nil {
		_ = pr.CloseWithError(encErr)
	}
	res := <-ch
	if res.err != nil {
		return nil, res.err
	}
	if encErr != nil {
		return nil, encErr
	}
	return res.manifest, nil
}

// DecryptAndExtractArchive decrypts an encrypted .arksysbackup stream, validates every entry against the whitelist and manifest.json, and writes the bundle to outDir.
func DecryptAndExtractArchive(ciphertext io.Reader, passphrase []byte, outDir string) (*Manifest, *ArchiveHeaderInfo, error) {
	if outDir == "" {
		return nil, nil, errors.New("output directory is required")
	}
	return decryptBundleInternal(ciphertext, passphrase, outDir)
}

// VerifyEncryptedArchive decrypts and validates an encrypted .arksysbackup stream completely in memory/streaming without writing any plaintext files to disk.
func VerifyEncryptedArchive(ciphertext io.Reader, passphrase []byte) (*Manifest, *ArchiveHeaderInfo, error) {
	return decryptBundleInternal(ciphertext, passphrase, "")
}

func decryptBundleInternal(ciphertext io.Reader, passphrase []byte, outDir string) (*Manifest, *ArchiveHeaderInfo, error) {
	if outDir != "" {
		if err := ensureCleanStagingDir(outDir); err != nil {
			return nil, nil, err
		}
	}

	pr, pw := io.Pipe()
	type decResult struct {
		hdr *ArchiveHeaderInfo
		err error
	}
	ch := make(chan decResult, 1)
	go func() {
		hdr, err := DecryptStream(ciphertext, pw, passphrase)
		if err != nil {
			_ = pw.CloseWithError(err)
			ch <- decResult{err: err}
			return
		}
		_ = pw.Close()
		ch <- decResult{hdr: hdr}
	}()

	manifest, unpackErr := unpackAndVerifyTarGz(pr, outDir)
	if unpackErr != nil {
		_ = pr.CloseWithError(unpackErr)
	}
	// Drain decrypt goroutine result first: an authentication or wrong-passphrase error is the root cause of a pipe error.
	res := <-ch
	if res.err != nil {
		if outDir != "" {
			_ = os.RemoveAll(outDir)
		}
		return nil, nil, res.err
	}
	if unpackErr != nil {
		if outDir != "" {
			_ = os.RemoveAll(outDir)
		}
		return nil, nil, unpackErr
	}
	return manifest, res.hdr, nil
}

func ensureCleanStagingDir(dir string) error {
	info, err := os.Lstat(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return os.MkdirAll(dir, 0700)
		}
		return err
	}
	if !info.IsDir() || (info.Mode()&os.ModeSymlink) != 0 {
		return fmt.Errorf("output path %s must be a real directory", dir)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	if len(entries) > 0 {
		return fmt.Errorf("output directory %s is not empty; specify a new or empty directory", dir)
	}
	return os.Chmod(dir, 0700)
}

// VerifyExtractedBundleDir validates an already-extracted staging directory on disk against its manifest.json and strict path whitelist.
func VerifyExtractedBundleDir(stagingDir string) (*Manifest, error) {
	info, err := os.Lstat(stagingDir)
	if err != nil {
		return nil, fmt.Errorf("failed to stat staging directory %s: %w", stagingDir, err)
	}
	if !info.IsDir() || (info.Mode()&os.ModeSymlink) != 0 {
		return nil, fmt.Errorf("staging path %s must be a real directory, not a symlink", stagingDir)
	}

	manifestPath := filepath.Join(stagingDir, manifestTarEntryName)
	mInfo, err := os.Lstat(manifestPath)
	if err != nil {
		return nil, fmt.Errorf("missing manifest.json in %s: %w", stagingDir, err)
	}
	if !mInfo.Mode().IsRegular() || mInfo.Size() > maxManifestBytes {
		return nil, fmt.Errorf("invalid manifest.json in %s", stagingDir)
	}
	rawManifest, err := os.ReadFile(manifestPath)
	if err != nil {
		return nil, err
	}
	manifest, expectedFiles, err := parseAndValidateManifest(rawManifest)
	if err != nil {
		return nil, err
	}

	sqlitePath := filepath.Join(stagingDir, sqliteTarEntryName)
	sInfo, err := os.Lstat(sqlitePath)
	if err != nil {
		return nil, fmt.Errorf("missing rqlite.sqlite in %s: %w", stagingDir, err)
	}
	if !sInfo.Mode().IsRegular() {
		return nil, errors.New("rqlite.sqlite in staging directory must be a regular file")
	}
	sqliteDigest, sqliteSize, err := ValidateSQLiteFileHeader(sqlitePath)
	if err != nil {
		return nil, err
	}
	if sqliteSize != manifest.SQLiteSizeBytes || sqliteDigest != manifest.SQLiteSHA256Hex {
		return nil, fmt.Errorf("rqlite.sqlite SHA-256/size mismatch against manifest (expected %s/%d, got %s/%d)",
			manifest.SQLiteSHA256Hex, manifest.SQLiteSizeBytes, sqliteDigest, sqliteSize)
	}

	filesRoot := filepath.Join(stagingDir, "files")
	seen := make(map[string]bool, len(expectedFiles))
	walkErr := filepath.WalkDir(filesRoot, func(curr string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if curr == filesRoot {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("symlink %s is forbidden in staging directory", curr)
		}
		if d.IsDir() {
			return nil
		}
		if !d.Type().IsRegular() {
			return fmt.Errorf("non-regular entry %s is forbidden in staging directory", curr)
		}
		relOS, err := filepath.Rel(filesRoot, curr)
		if err != nil {
			return err
		}
		rel := filepath.ToSlash(relOS)
		if _, ok := LookupPermittedPath(rel); !ok {
			return fmt.Errorf("unexpected file %q in staging directory is not in restore whitelist", rel)
		}
		exp, ok := expectedFiles[rel]
		if !ok {
			return fmt.Errorf("unexpected file %q in staging directory is not listed in manifest.json", rel)
		}
		digest, size, err := hashFileSHA256(curr)
		if err != nil {
			return err
		}
		if size != exp.SizeBytes || digest != exp.SHA256Hex {
			return fmt.Errorf("file %s failed SHA-256 verification against manifest.json", rel)
		}
		seen[rel] = true
		return nil
	})
	if walkErr != nil {
		return nil, walkErr
	}
	for rel := range expectedFiles {
		if !seen[rel] {
			return nil, fmt.Errorf("manifest file %s is missing from staging directory", rel)
		}
	}
	return manifest, nil
}

func unpackAndVerifyTarGz(r io.Reader, outDir string) (*Manifest, error) {
	gzr, err := gzip.NewReader(r)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid gzip payload: %v", ErrCorruptArchive, err)
	}
	defer gzr.Close()

	tr := tar.NewReader(gzr)

	// Entry 0 MUST be manifest.json so all subsequent entries are checked against declared sizes and hashes.
	firstHdr, err := tr.Next()
	if err != nil {
		return nil, fmt.Errorf("%w: missing manifest.json in tar stream: %v", ErrCorruptArchive, err)
	}
	if firstHdr.Typeflag != tar.TypeReg && firstHdr.Typeflag != tar.TypeRegA {
		return nil, fmt.Errorf("%w: manifest.json must be a regular file", ErrCorruptArchive)
	}
	if firstHdr.Name != manifestTarEntryName {
		return nil, fmt.Errorf("%w: first archive entry must be %s (got %q)", ErrCorruptArchive, manifestTarEntryName, firstHdr.Name)
	}
	if firstHdr.Size <= 0 || firstHdr.Size > maxManifestBytes {
		return nil, fmt.Errorf("%w: invalid manifest.json size %d", ErrCorruptArchive, firstHdr.Size)
	}
	rawManifest, err := io.ReadAll(io.LimitReader(tr, maxManifestBytes+1))
	if err != nil || int64(len(rawManifest)) != firstHdr.Size {
		return nil, fmt.Errorf("%w: failed reading manifest.json", ErrCorruptArchive)
	}

	manifest, expectedFiles, err := parseAndValidateManifest(rawManifest)
	if err != nil {
		return nil, err
	}

	if outDir != "" {
		if err := writeStagingFileExclusive(filepath.Join(outDir, manifestTarEntryName), bytes.NewReader(rawManifest), int64(len(rawManifest))); err != nil {
			return nil, err
		}
	}

	sawSQLite := false
	seenFiles := make(map[string]bool, len(expectedFiles))

	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("%w: tar stream error: %v", ErrCorruptArchive, err)
		}

		if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA {
			return nil, fmt.Errorf("%w: non-regular tar entry %q (type %v) is forbidden", ErrCorruptArchive, hdr.Name, hdr.Typeflag)
		}
		if hdr.Name == "" || strings.HasPrefix(hdr.Name, "/") || strings.Contains(hdr.Name, "\\") || strings.Contains(hdr.Name, "..") || path.Clean(hdr.Name) != hdr.Name {
			return nil, fmt.Errorf("%w: unsafe tar entry path %q", ErrCorruptArchive, hdr.Name)
		}

		switch {
		case hdr.Name == sqliteTarEntryName:
			if sawSQLite {
				return nil, fmt.Errorf("%w: duplicate %s entry", ErrCorruptArchive, sqliteTarEntryName)
			}
			if hdr.Size < 100 || hdr.Size > maxSQLiteBytes || hdr.Size != manifest.SQLiteSizeBytes {
				return nil, fmt.Errorf("%w: %s size %d does not match manifest (%d)", ErrCorruptArchive, sqliteTarEntryName, hdr.Size, manifest.SQLiteSizeBytes)
			}
			var magic [16]byte
			if _, err := io.ReadFull(tr, magic[:]); err != nil {
				return nil, fmt.Errorf("%w: truncated SQLite header: %v", ErrCorruptArchive, err)
			}
			if string(magic[:]) != SQLiteHeaderMagic {
				return nil, fmt.Errorf("%w: invalid SQLite header magic in %s", ErrCorruptArchive, sqliteTarEntryName)
			}
			combined := io.MultiReader(bytes.NewReader(magic[:]), tr)
			digest, n, err := consumeAndOptionallyWrite(combined, hdr.Size, outDir, sqliteTarEntryName)
			if err != nil {
				return nil, err
			}
			if n != manifest.SQLiteSizeBytes || digest != manifest.SQLiteSHA256Hex {
				return nil, fmt.Errorf("%w: %s SHA-256 mismatch against manifest", ErrCorruptArchive, sqliteTarEntryName)
			}
			sawSQLite = true

		case strings.HasPrefix(hdr.Name, filesTarPrefix):
			rel := strings.TrimPrefix(hdr.Name, filesTarPrefix)
			if _, ok := LookupPermittedPath(rel); !ok {
				return nil, fmt.Errorf("%w: tar entry %q is not in the permitted restore whitelist", ErrCorruptArchive, rel)
			}
			if seenFiles[rel] {
				return nil, fmt.Errorf("%w: duplicate tar entry %q", ErrCorruptArchive, rel)
			}
			exp, ok := expectedFiles[rel]
			if !ok {
				return nil, fmt.Errorf("%w: tar entry %q is not declared in manifest.json", ErrCorruptArchive, rel)
			}
			if hdr.Size < 0 || hdr.Size > maxConfigFileBytes || hdr.Size != exp.SizeBytes {
				return nil, fmt.Errorf("%w: file %q size %d does not match manifest (%d)", ErrCorruptArchive, rel, hdr.Size, exp.SizeBytes)
			}
			digest, n, err := consumeAndOptionallyWrite(tr, hdr.Size, outDir, filepath.Join("files", filepath.FromSlash(rel)))
			if err != nil {
				return nil, err
			}
			if n != exp.SizeBytes || digest != exp.SHA256Hex {
				return nil, fmt.Errorf("%w: file %q SHA-256 mismatch against manifest", ErrCorruptArchive, rel)
			}
			seenFiles[rel] = true

		default:
			return nil, fmt.Errorf("%w: unexpected tar entry %q", ErrCorruptArchive, hdr.Name)
		}
	}

	if !sawSQLite {
		return nil, fmt.Errorf("%w: archive is missing %s", ErrCorruptArchive, sqliteTarEntryName)
	}
	for rel := range expectedFiles {
		if !seenFiles[rel] {
			return nil, fmt.Errorf("%w: archive is missing declared manifest file %q", ErrCorruptArchive, rel)
		}
	}

	return manifest, nil
}

func consumeAndOptionallyWrite(r io.Reader, expectedSize int64, outDir, relDest string) (string, int64, error) {
	h := sha256.New()
	if outDir == "" {
		n, err := io.Copy(h, io.LimitReader(r, expectedSize+1))
		if err != nil {
			return "", 0, err
		}
		return hex.EncodeToString(h.Sum(nil)), n, nil
	}
	destPath := filepath.Join(outDir, relDest)
	if err := os.MkdirAll(filepath.Dir(destPath), 0700); err != nil {
		return "", 0, err
	}
	f, err := os.OpenFile(destPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return "", 0, err
	}
	n, copyErr := io.Copy(io.MultiWriter(f, h), io.LimitReader(r, expectedSize+1))
	syncErr := f.Sync()
	closeErr := f.Close()
	if copyErr != nil {
		return "", 0, copyErr
	}
	if syncErr != nil {
		return "", 0, syncErr
	}
	if closeErr != nil {
		return "", 0, closeErr
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

func writeStagingFileExclusive(destPath string, r io.Reader, expectedSize int64) error {
	if err := os.MkdirAll(filepath.Dir(destPath), 0700); err != nil {
		return err
	}
	f, err := os.OpenFile(destPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	n, err := io.Copy(f, io.LimitReader(r, expectedSize+1))
	if err != nil || n != expectedSize {
		f.Close()
		return fmt.Errorf("failed writing staging file %s", destPath)
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func parseAndValidateManifest(raw []byte) (*Manifest, map[string]ManifestFileEntry, error) {
	var m Manifest
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return nil, nil, fmt.Errorf("%w: invalid manifest.json: %v", ErrCorruptArchive, err)
	}
	if m.FormatVersion != ManifestFormatVersion {
		return nil, nil, fmt.Errorf("unsupported backup manifest format_version %d (expected %d)", m.FormatVersion, ManifestFormatVersion)
	}
	if len(m.SQLiteSHA256Hex) != 64 || m.SQLiteSizeBytes < 100 {
		return nil, nil, fmt.Errorf("%w: invalid sqlite metadata in manifest.json", ErrCorruptArchive)
	}
	if _, err := hex.DecodeString(m.SQLiteSHA256Hex); err != nil {
		return nil, nil, fmt.Errorf("%w: invalid sqlite_sha256 hex in manifest.json", ErrCorruptArchive)
	}

	byPath := make(map[string]ManifestFileEntry, len(m.Files))
	mandatorySeen := make(map[string]bool)
	for _, entry := range m.Files {
		spec, ok := LookupPermittedPath(entry.ArchiveRelPath)
		if !ok {
			return nil, nil, fmt.Errorf("%w: manifest contains non-whitelisted path %q", ErrCorruptArchive, entry.ArchiveRelPath)
		}
		if _, dup := byPath[entry.ArchiveRelPath]; dup {
			return nil, nil, fmt.Errorf("%w: duplicate manifest path %q", ErrCorruptArchive, entry.ArchiveRelPath)
		}
		if len(entry.SHA256Hex) != 64 || entry.SizeBytes < 0 || entry.SizeBytes > maxConfigFileBytes {
			return nil, nil, fmt.Errorf("%w: invalid digest/size for %q in manifest.json", ErrCorruptArchive, entry.ArchiveRelPath)
		}
		if _, err := hex.DecodeString(entry.SHA256Hex); err != nil {
			return nil, nil, fmt.Errorf("%w: invalid sha256 hex for %q in manifest.json", ErrCorruptArchive, entry.ArchiveRelPath)
		}
		if spec.Mandatory {
			mandatorySeen[spec.ArchiveRelPath] = true
		}
		byPath[entry.ArchiveRelPath] = entry
	}

	for _, spec := range permittedArchivePaths {
		if spec.Mandatory && !mandatorySeen[spec.ArchiveRelPath] {
			return nil, nil, fmt.Errorf("%w: manifest is missing mandatory file %q", ErrCorruptArchive, spec.ArchiveRelPath)
		}
	}
	return &m, byPath, nil
}
