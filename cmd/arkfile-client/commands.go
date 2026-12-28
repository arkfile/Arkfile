// commands.go - Upload, download, list-files, tags, share, and generate-test-file commands.
// Uses streaming per-chunk AES-GCM encryption via crypto_utils.go helpers.

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/arkfile/Arkfile/cli/secureinput"
	"github.com/arkfile/Arkfile/crypto"
	"github.com/google/uuid"
)

// ============================================================
// UPLOAD COMMAND
// ============================================================

// multiStringFlag implements flag.Value for repeatable --file flags.
// Each occurrence appends to the slice. This is what enables
//
//	arkfile-client upload --file a --file b --file c
type multiStringFlag []string

func (m *multiStringFlag) String() string {
	return strings.Join(*m, ", ")
}

func (m *multiStringFlag) Set(v string) error {
	*m = append(*m, v)
	return nil
}

type accountKDFMetadata struct {
	Salt    []byte
	SaltB64 string
	Profile int
}

func fetchAccountKDFMetadata(client *HTTPClient, session *AuthSession) (*accountKDFMetadata, error) {
	resp, err := client.makeRequest("GET", "/api/auth/crypto-metadata", nil, session.AccessToken)
	if err != nil {
		return nil, fmt.Errorf("failed to load Account Key metadata: %w", err)
	}
	saltB64, ok := resp.Data["account_kdf_salt"].(string)
	if !ok {
		return nil, fmt.Errorf("account response missing account_kdf_salt")
	}
	profile, ok := resp.Data["account_kdf_profile"].(float64)
	if !ok || int(profile) != int(crypto.OwnerEnvelopeKDFProfile()) {
		return nil, fmt.Errorf("account response has unsupported account_kdf_profile")
	}
	salt, err := crypto.DecodeBase64(saltB64)
	if err != nil {
		return nil, fmt.Errorf("invalid account KDF salt: %w", err)
	}
	if err := crypto.ValidatePasswordSalt(salt); err != nil {
		return nil, fmt.Errorf("invalid account KDF salt: %w", err)
	}
	return &accountKDFMetadata{
		Salt:    salt,
		SaltB64: saltB64,
		Profile: int(profile),
	}, nil
}

func fetchAccountKDFSalt(client *HTTPClient, session *AuthSession) ([]byte, error) {
	metadata, err := fetchAccountKDFMetadata(client, session)
	if err != nil {
		return nil, err
	}
	return metadata.Salt, nil
}

func getOptionalAccountKey(client *HTTPClient, session *AuthSession) []byte {
	metadata, err := fetchAccountKDFMetadata(client, session)
	if err != nil {
		return nil
	}
	agentClient, err := NewAgentClient()
	if err != nil {
		return nil
	}
	accountKey, _ := agentClient.GetAccountKey(
		session.AccessToken,
		metadata.SaltB64,
		metadata.Profile,
	)
	return accountKey
}

// collectUploadInputs builds the deduplicated, deterministically-ordered
// list of files to upload from the various input sources:
//   - repeatable --file flag values
//   - positional args
//   - --dir DIR (non-recursive by default; --recursive opts in)
//
// Hidden files (starting with '.') are skipped. Non-regular files are
// skipped. Symlinks that resolve outside the supplied --dir root are
// rejected so a malicious symlink cannot exfiltrate arbitrary files.
//
// Returns paths in stable sorted order so behavior is reproducible.
func collectUploadInputs(fileFlags []string, positional []string, dir string, recursive bool) ([]string, error) {
	seen := make(map[string]struct{})
	results := make([]string, 0, len(fileFlags)+len(positional))

	addPath := func(p string) error {
		abs, err := filepath.Abs(p)
		if err != nil {
			return fmt.Errorf("failed to resolve %s: %w", p, err)
		}
		if _, ok := seen[abs]; ok {
			return nil
		}
		if err := isSeekableFile(p); err != nil {
			return fmt.Errorf("not uploadable: %w", err)
		}
		seen[abs] = struct{}{}
		results = append(results, p)
		return nil
	}

	for _, p := range fileFlags {
		if p == "" {
			continue
		}
		if err := addPath(p); err != nil {
			return nil, err
		}
	}
	for _, p := range positional {
		if p == "" {
			continue
		}
		if err := addPath(p); err != nil {
			return nil, err
		}
	}

	if dir != "" {
		dirAbs, err := filepath.Abs(dir)
		if err != nil {
			return nil, fmt.Errorf("failed to resolve --dir: %w", err)
		}
		walkErr := filepath.Walk(dir, func(path string, info os.FileInfo, werr error) error {
			if werr != nil {
				return werr
			}
			// Skip dotfiles and dot-directories.
			base := filepath.Base(path)
			if base != "." && strings.HasPrefix(base, ".") {
				if info.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			if info.IsDir() {
				if path == dir {
					return nil
				}
				if !recursive {
					return filepath.SkipDir
				}
				return nil
			}
			// Only regular files. This excludes sockets, pipes, devices, etc.
			if info.Mode()&os.ModeType != 0 {
				// Possibly a symlink: resolve and ensure it stays inside dirAbs.
				if info.Mode()&os.ModeSymlink != 0 {
					real, err := filepath.EvalSymlinks(path)
					if err != nil {
						logVerbose("Skipping symlink %s: %v", path, err)
						return nil
					}
					realAbs, err := filepath.Abs(real)
					if err != nil {
						return nil
					}
					rel, err := filepath.Rel(dirAbs, realAbs)
					if err != nil || strings.HasPrefix(rel, "..") {
						logVerbose("Skipping symlink that escapes --dir root: %s -> %s", path, realAbs)
						return nil
					}
					st, err := os.Stat(realAbs)
					if err != nil || !st.Mode().IsRegular() {
						return nil
					}
					// Fall through and add the resolved path.
					path = realAbs
				} else {
					return nil
				}
			}
			abs, err := filepath.Abs(path)
			if err != nil {
				return nil
			}
			if _, ok := seen[abs]; ok {
				return nil
			}
			seen[abs] = struct{}{}
			results = append(results, path)
			return nil
		})
		if walkErr != nil {
			return nil, fmt.Errorf("failed to walk --dir: %w", walkErr)
		}
	}

	sort.Strings(results)
	return results, nil
}

func handleUploadCommand(client *HTTPClient, config *ClientConfig, args []string) error {
	fs := flag.NewFlagSet("upload", flag.ExitOnError)
	var fileFlags multiStringFlag
	fs.Var(&fileFlags, "file", "Path to a file to upload (may be repeated for multiple files)")
	dir := fs.String("dir", "", "Directory of files to upload (non-recursive by default)")
	recursive := fs.Bool("recursive", false, "When used with --dir, recurse into subdirectories")
	passwordType := fs.String("password-type", "account", "Password type: account or custom")
	hint := fs.String("hint", "", "Password hint (for custom password) -- one hint applies to every file in the batch")
	tagsFlag := fs.String("tags", "", "Comma-separated owner tags applied to every file in the batch (e.g. tag-1,Food,activity)")
	force := fs.Bool("force", false, "Force upload even if a file is a duplicate")
	passwordStdin := fs.Bool("password-stdin", false, "Read custom password from stdin")

	fs.Usage = func() {
		fmt.Printf("Usage: arkfile-client upload [--file FILE]... [PATHS...] [--dir DIR [--recursive]] [--password-type account|custom] [--hint HINT] [--tags TAGS] [--force] [--password-stdin]\n\n" +
			"Encrypt and upload one or more files sequentially using streaming per-chunk AES-GCM.\n" +
			"Multiple files may be supplied via repeated --file flags, positional path arguments, and/or a --dir.\n" +
			"One password, one hint, and one --tags list apply to every file in the batch.\n" +
			"Files are uploaded one at a time. Per-file failures are logged and skipped; fatal\n" +
			"conditions (auth expired, quota exceeded, account disabled, server's per-user upload\n" +
			"session cap reached) abort the batch and the remaining files are reported as skipped.\n" +
			"The JWT is refreshed proactively between files when within 5 minutes of expiry.\n")
	}

	if err := fs.Parse(args); err != nil {
		return err
	}
	defer withPasswordStdin(*passwordStdin)()

	tagsPlaintext := ""
	if strings.TrimSpace(*tagsFlag) != "" {
		canonical, cerr := crypto.ParseAndCanonicalizeTags(*tagsFlag)
		if cerr != nil {
			return fmt.Errorf("invalid --tags: %w", cerr)
		}
		tagsPlaintext = crypto.SerializeTags(canonical)
	}

	files, err := collectUploadInputs([]string(fileFlags), fs.Args(), *dir, *recursive)
	if err != nil {
		return err
	}
	if len(files) == 0 {
		return fmt.Errorf("no files supplied: provide --file, positional arguments, and/or --dir")
	}

	// Resolve session and account key once for the whole batch.
	session, err := requireSession(config)
	if err != nil {
		return err
	}

	accountKey, err := requireAccountKey(client, config)
	if err != nil {
		return err
	}
	defer clearBytes(accountKey)
	accountKDFSalt, err := fetchAccountKDFSalt(client, session)
	if err != nil {
		return err
	}

	// A custom password is prompted once for the batch, while each file gets
	// its own random public salt and therefore its own Custom Key.
	var customPassword []byte
	var finalPasswordType string
	switch *passwordType {
	case "account":
		finalPasswordType = "account"
	case "custom":
		customPass, err := readPasswordWithStrengthCheck(
			"Enter custom password for this batch: ",
			"custom",
		)
		if err != nil {
			return fmt.Errorf("failed to read custom password: %w", err)
		}
		defer clearBytes(customPass)
		customPassword = customPass
		finalPasswordType = "custom"
	default:
		return fmt.Errorf("invalid --password-type: must be 'account' or 'custom'")
	}

	// Two-stage SIGINT handling:
	// First Ctrl+C finishes the active file cleanly and skips remaining files in the queue.
	// Second Ctrl+C cancels abortCtx immediately and aborts the active server upload session.
	var interrupted atomic.Bool
	abortCtx, abortCancel := context.WithCancel(context.Background())
	defer abortCancel()

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, os.Interrupt)
	defer signal.Stop(sigCh)
	go func() {
		for range sigCh {
			if !interrupted.Swap(true) {
				fmt.Fprintln(os.Stderr, "\n[!] Interrupt received: finishing current file and skipping remaining files (press Ctrl+C again to abort immediately)...")
				continue
			}
			fmt.Fprintln(os.Stderr, "\n[!] Second interrupt received: aborting current upload and cleaning up session...")
			abortCancel()
			return
		}
	}()

	if len(files) > 1 {
		fmt.Printf("Uploading %d files sequentially...\n", len(files))
	}

	succeeded := 0
	failed := 0
	skipped := 0
	var fatalReason string

	for i, path := range files {
		if interrupted.Load() {
			skipped++
			fmt.Printf("[!] %s: skipped (interrupted)\n", filepath.Base(path))
			continue
		}

		// Preemptively refresh the JWT if it's near expiry. This
		// prevents mid-chunk 401s on long batches.
		if rerr := ensureFreshSessionToken(client, session, 0); rerr != nil {
			fatalReason = batchSessionEndedSummary(notStarted(rerr), "uploaded", succeeded > 0, len(files)-i-1)
			if fatalReason == "" {
				fatalReason = fmt.Sprintf("session refresh failed before %s: %v", filepath.Base(path), rerr)
			}
			fmt.Printf("[X] %s: %s\n", filepath.Base(path), fatalReason)
			// Mark this file failed, then mark remaining as skipped.
			failed++
			for j := i + 1; j < len(files); j++ {
				fmt.Printf("[!] %s: skipped (session expired earlier in batch)\n", filepath.Base(files[j]))
				skipped++
			}
			break
		}

		fileID, err := uploadOneFile(
			abortCtx, client, session, accountKey, accountKDFSalt, customPassword,
			finalPasswordType, *hint, tagsPlaintext, path, *force,
		)
		if err == nil {
			succeeded++
			fmt.Printf("[OK] %s (file_id=%s)\n", filepath.Base(path), fileID)
			continue
		}

		if abortCtx.Err() != nil {
			fatalReason = "interrupted"
			failed++
			fmt.Printf("[X] %s: %s\n", filepath.Base(path), err)
			for j := i + 1; j < len(files); j++ {
				fmt.Printf("[!] %s: skipped (interrupted)\n", filepath.Base(files[j]))
				skipped++
			}
			break
		}

		// Classify error.
		if isFatalUploadError(err) {
			fatalReason = batchSessionEndedSummary(err, "uploaded", succeeded > 0, len(files)-i-1)
			if fatalReason == "" {
				fatalReason = err.Error()
			}
			failed++
			fmt.Printf("[X] %s: %s\n", filepath.Base(path), err)
			for j := i + 1; j < len(files); j++ {
				fmt.Printf("[!] %s: skipped (aborted after fatal error)\n", filepath.Base(files[j]))
				skipped++
			}
			break
		}

		// Non-fatal: record and continue.
		failed++
		fmt.Printf("[X] %s: %s\n", filepath.Base(path), err)
	}

	// Final summary line.
	if len(files) > 1 || failed > 0 || skipped > 0 {
		fmt.Printf("\nUploaded: %d. Failed: %d. Skipped: %d.\n", succeeded, failed, skipped)
		if fatalReason != "" {
			fmt.Printf("Aborted: %s\n", fatalReason)
		}
	}

	if failed > 0 || skipped > 0 {
		// Non-zero exit: scripts can detect partial failure cleanly.
		// We still return a Go error so main()'s logError + os.Exit(1)
		// path runs.
		return fmt.Errorf("batch finished with %d failed and %d skipped (uploaded %d/%d)",
			failed, skipped, succeeded, len(files))
	}

	return nil
}

// uploadOneFile performs the full per-file upload pipeline using the
// already-resolved session, accountKey and KEK. Used by the multi-file
// batch loop. Errors classified as fatal by isFatalUploadError() abort
// the batch; other errors mark the file as failed and the loop moves on.
//
// The file_id is generated client-side as a UUIDv4 before any
// encryption, because it is an input to the AAD bound to chunks, the FEK
// envelope, and the metadata fields. On HTTP 409 / file_id_conflict from
// the server (vanishingly rare in practice), the client retries with a
// freshly minted UUID up to 3 times, then surfaces a hard error.
func uploadOneFile(
	ctx context.Context,
	client *HTTPClient,
	session *AuthSession,
	accountKey, accountKDFSalt, customPassword []byte,
	finalPasswordType, hint, tagsPlaintext, filePath string,
	force bool,
) (string, error) {
	if err := isSeekableFile(filePath); err != nil {
		return "", err
	}

	// Compute plaintext SHA-256 for deduplication.
	logVerbose("Computing SHA-256 digest of %s...", filePath)
	sha256hex, err := computeStreamingSHA256Context(ctx, filePath)
	if err != nil {
		return "", fmt.Errorf("failed to compute SHA-256: %w", err)
	}
	logVerbose("Plaintext SHA-256: %s", sha256hex)

	// Hashing a multi-tens-of-GB file on slow storage can span a 30-minute JWT
	// lifetime; refresh proactively before dedup and upload initialization.
	if rerr := ensureFreshSessionToken(client, session, jwtRefreshThreshold); rerr != nil {
		return "", notStarted(fmt.Errorf("%w: session refresh failed after hashing", rerr))
	}

	// Deduplication check (unless --force). Duplicates are non-fatal:
	// the file is fine, just already uploaded. Reported as a skippable
	// failure so the rest of the batch can continue.
	if !force {
		agentClient, agentErr := NewAgentClient()
		if agentErr == nil {
			dedupResult, dedupErr := performDedupCheck(agentClient, client, session, accountKey, sha256hex)
			if dedupErr == nil && dedupResult.IsDuplicate {
				if dedupResult.Filename != "" {
					return "", fmt.Errorf("duplicate of '%s' (file_id=%s); use --force to upload anyway", dedupResult.Filename, dedupResult.FileID)
				}
				return "", fmt.Errorf("duplicate (file_id=%s); use --force to upload anyway", dedupResult.FileID)
			}
		}
	}

	// Owner of any newly uploaded file is the authenticated user. This
	// is bound into metadata AAD and must match what the server stores
	// in file_metadata.owner_username.
	ownerUsername := session.Username

	filename := filepath.Base(filePath)

	fileInfo, err := os.Stat(filePath)
	if err != nil {
		return "", fmt.Errorf("failed to stat file: %w", err)
	}
	fileSizeBytes := fileInfo.Size()
	if fileSizeBytes == 0 {
		return "", fmt.Errorf("cannot upload empty file (0 bytes): %s", filepath.Base(filePath))
	}
	chunkSizeBytes := int64(crypto.PlaintextChunkSize())
	chunkCount := (fileSizeBytes + chunkSizeBytes - 1) / chunkSizeBytes
	if chunkCount == 0 {
		chunkCount = 1
	}
	totalEncSize := calculateTotalEncryptedSize(fileSizeBytes)
	ownerEnvelopeSalt := accountKDFSalt
	kek := accountKey
	if finalPasswordType == "custom" {
		ownerEnvelopeSalt, err = crypto.GeneratePasswordSalt()
		if err != nil {
			return "", fmt.Errorf("failed to generate Custom Key salt: %w", err)
		}
		kek, err = crypto.DeriveCustomPasswordKey(customPassword, ownerEnvelopeSalt)
		if err != nil {
			return "", fmt.Errorf("failed to derive Custom Key: %w", err)
		}
		defer clearBytes(kek)
	}

	keyTypeByte := byte(0x01)
	if finalPasswordType == "custom" {
		keyTypeByte = 0x02
	}

	logVerbose("Uploading %s (%s), %d chunks", filename, formatFileSize(fileSizeBytes), chunkCount)

	// Retry loop for file_id collisions. The client
	// retries up to 3 times with a fresh UUIDv4 each time. Each attempt
	// re-runs the full encrypt-and-init sequence because every AAD-bound
	// ciphertext (FEK envelope, metadata fields) depends on file_id.
	const maxFileIDAttempts = 3
	var lastErr error
	for attempt := 1; attempt <= maxFileIDAttempts; attempt++ {
		fileID := uuid.New().String()
		logVerbose("Attempt %d/%d: minting file_id=%s", attempt, maxFileIDAttempts, fileID)

		// Generate FEK once per attempt (a colliding file_id implies a
		// fresh upload context end-to-end).
		fek, ferr := generateFEK()
		if ferr != nil {
			return "", fmt.Errorf("failed to generate file encryption key: %w", ferr)
		}

		encryptedFEKB64, werr := wrapFEK(fek, kek, ownerEnvelopeSalt, finalPasswordType, fileID)
		if werr != nil {
			clearBytes(fek)
			return "", fmt.Errorf("failed to wrap FEK: %w", werr)
		}

		encFilenameB64, fnNonceB64, encSHA256B64, shaNonceB64, merr :=
			encryptMetadata(filename, sha256hex, accountKey, fileID, ownerUsername)
		if merr != nil {
			clearBytes(fek)
			return "", fmt.Errorf("failed to encrypt metadata: %w", merr)
		}

		encHintB64, hintNonceB64, herr := encryptPasswordHint(hint, accountKey, fileID, ownerUsername)
		if herr != nil {
			clearBytes(fek)
			return "", fmt.Errorf("failed to encrypt password hint: %w", herr)
		}

		encTagsB64, tagsNonceB64, terr := encryptTags(tagsPlaintext, accountKey, fileID, ownerUsername)
		if terr != nil {
			clearBytes(fek)
			return "", fmt.Errorf("failed to encrypt tags: %w", terr)
		}

		returnedFileID, derr := doChunkedUpload(ctx, client, session, &ChunkedUploadParams{
			FilePath:             filePath,
			FileID:               fileID,
			OwnerUsername:        ownerUsername,
			FEK:                  fek,
			KeyTypeByte:          keyTypeByte,
			EncryptedFEKB64:      encryptedFEKB64,
			EncFilenameB64:       encFilenameB64,
			FnNonceB64:           fnNonceB64,
			EncSHA256B64:         encSHA256B64,
			ShaNonceB64:          shaNonceB64,
			PasswordType:         finalPasswordType,
			EncPasswordHintB64:   encHintB64,
			PasswordHintNonceB64: hintNonceB64,
			EncTagsB64:           encTagsB64,
			TagsNonceB64:         tagsNonceB64,
			FileSizeBytes:        fileSizeBytes,
			TotalEncSize:         totalEncSize,
			ChunkCount:           chunkCount,
			ChunkSizeBytes:       chunkSizeBytes,
		})
		// Clear FEK as soon as the upload returns (success or failure).
		clearBytes(fek)

		if derr == nil {
			fileID = returnedFileID
			logVerbose("Upload complete: file=%s size=%s file_id=%s", filename, formatFileSize(fileSizeBytes), fileID)
			// Store digest in agent cache for fast dedup on future uploads.
			agentClient, agentErr := NewAgentClient()
			if agentErr == nil {
				if err := agentClient.AddDigest(fileID, sha256hex, session.AccessToken); err != nil {
					logVerbose("Warning: failed to store digest in cache: %v", err)
				}
			}
			return fileID, nil
		}

		// Detect file_id_conflict (stable server error code).
		if isFileIDConflict(derr) {
			lastErr = derr
			logVerbose("Attempt %d/%d: file_id_conflict -- regenerating", attempt, maxFileIDAttempts)
			continue
		}

		// Any other failure aborts immediately.
		return "", fmt.Errorf("upload failed: %w", derr)
	}

	return "", fmt.Errorf("%w (last server response: %v)", errFileIDConflictExhausted, lastErr)
}

// isFileIDConflict returns true when the error came from an HTTP 409
// with the stable server code "file_id_conflict".
// We accept either an exact Response.Error match or a textual substring
// match for robustness against minor server framing differences.
func isFileIDConflict(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "http 409") && strings.Contains(msg, "file_id_conflict")
}

// ChunkedUploadParams holds all parameters for a chunked upload.
//
// FileID is the client-generated UUIDv4 that the server validates and
// stores in `file_metadata.file_id`. It is also bound into the AAD of
// every chunk and the FEK envelope. OwnerUsername is bound into the
// AAD of the metadata fields (filename and SHA-256 digest).
type ChunkedUploadParams struct {
	FilePath             string
	FileID               string
	OwnerUsername        string
	FEK                  []byte
	KeyTypeByte          byte
	EncryptedFEKB64      string
	EncFilenameB64       string
	FnNonceB64           string
	EncSHA256B64         string
	ShaNonceB64          string
	PasswordType         string
	EncPasswordHintB64   string // empty = omit from init payload
	PasswordHintNonceB64 string // empty = omit from init payload
	EncTagsB64           string // empty = omit from init payload
	TagsNonceB64         string // empty = omit from init payload
	FileSizeBytes        int64
	TotalEncSize         int64
	ChunkCount           int64
	ChunkSizeBytes       int64
}

// cancelUploadSessionBestEffort aborts an in-progress server upload session on
// failure or cancellation so S3 multipart parts and per-user session slots are
// released immediately rather than waiting 24 hours for session expiry.
func cancelUploadSessionBestEffort(client *HTTPClient, session *AuthSession, uploadID string) {
	if client == nil || session == nil || uploadID == "" {
		return
	}
	_ = ensureFreshSessionToken(client, session, jwtRefreshThreshold)

	cancelCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	doDelete := func() (*http.Response, error) {
		req, err := http.NewRequestWithContext(cancelCtx, http.MethodDelete, client.baseURL+"/api/uploads/"+uploadID, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+session.AccessToken)
		return client.client.Do(req)
	}

	resp, err := doDelete()
	if err != nil {
		logVerbose("Warning: failed to cancel upload session %s: %v", uploadID, err)
		return
	}
	if resp.StatusCode == http.StatusUnauthorized {
		refreshErr := refreshAfterUnauthorized(client, session, resp.Body)
		resp.Body.Close()
		if refreshErr != nil {
			return
		}
		resp, err = doDelete()
		if err != nil {
			logVerbose("Warning: failed to cancel upload session %s after refresh: %v", uploadID, err)
			return
		}
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
}

// doChunkedUpload performs the streaming chunked upload to the server.
// Opens the file, reads it in plaintext chunks, encrypts each chunk,
// and streams multipart chunks to the server's chunked upload endpoint.
func doChunkedUpload(ctx context.Context, client *HTTPClient, session *AuthSession, params *ChunkedUploadParams) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", notStarted(fmt.Errorf("upload interrupted before init: %w", err))
	}
	chunkSize := crypto.PlaintextChunkSize()

	// Step 1: Initialize upload session - send exactly what the server expects.
	// Client supplies file_id (UUIDv4); server validates and
	// returns HTTP 409 with stable error code "file_id_conflict" on
	// collision.
	initPayload := map[string]interface{}{
		"file_id":             params.FileID,
		"encrypted_filename":  params.EncFilenameB64,
		"filename_nonce":      params.FnNonceB64,
		"encrypted_sha256sum": params.EncSHA256B64,
		"sha256sum_nonce":     params.ShaNonceB64,
		"encrypted_fek":       params.EncryptedFEKB64,
		"total_size":          params.TotalEncSize,
		"chunk_size":          int64(chunkSize),
		"password_type":       params.PasswordType,
	}
	// Empty hint: omit both fields (do not send empty strings).
	if params.EncPasswordHintB64 != "" && params.PasswordHintNonceB64 != "" {
		initPayload["encrypted_password_hint"] = params.EncPasswordHintB64
		initPayload["password_hint_nonce"] = params.PasswordHintNonceB64
	}
	// Empty tags: omit both fields (do not send empty strings at upload init).
	if params.EncTagsB64 != "" && params.TagsNonceB64 != "" {
		initPayload["encrypted_tags"] = params.EncTagsB64
		initPayload["tags_nonce"] = params.TagsNonceB64
	}

	initResp, err := client.makeRequestWithSession("POST", "/api/uploads/init", initPayload, session)
	if err != nil {
		return "", notStarted(fmt.Errorf("failed to initialize upload: %w", err))
	}

	uploadID, ok := initResp.Data["session_id"].(string)
	if !ok || uploadID == "" {
		return "", fmt.Errorf("server did not return session_id")
	}

	completed := false
	defer func() {
		if !completed {
			cancelUploadSessionBestEffort(client, session, uploadID)
		}
	}()

	logVerbose("Upload initialized with ID: %s", uploadID)

	// Step 2: Open file and stream chunks
	f, err := os.Open(params.FilePath)
	if err != nil {
		return "", fmt.Errorf("failed to open file: %w", err)
	}
	defer f.Close()

	buf := make([]byte, chunkSize)
	var chunkIndex int64

	for {
		if err := ctx.Err(); err != nil {
			return "", fmt.Errorf("upload interrupted at chunk %d: %w", chunkIndex, err)
		}
		n, readErr := io.ReadFull(f, buf)
		if n == 0 && readErr == io.EOF {
			break
		}
		if readErr != nil && readErr != io.ErrUnexpectedEOF && readErr != io.EOF {
			return "", fmt.Errorf("failed to read file at chunk %d: %w", chunkIndex, readErr)
		}

		plaintext := buf[:n]

		// Encrypt the chunk. AAD binds (file_id, chunk_index,
		// total_chunks) so that the server cannot swap/reorder/truncate
		// chunks at decrypt time.
		encryptedChunk, err := encryptChunk(plaintext, params.FEK, params.FileID, chunkIndex, params.ChunkCount)
		if err != nil {
			return "", fmt.Errorf("failed to encrypt chunk %d: %w", chunkIndex, err)
		}

		// Refresh the JWT proactively if it is near expiry before uploading
		// the chunk. This ensures long uploads on slow connections (e.g. 6 GB
		// at 1 MB/s) never hit a mid-chunk 401.
		if rerr := ensureFreshSessionToken(client, session, 0); rerr != nil {
			return "", fmt.Errorf("%w: session refresh failed before chunk %d", rerr, chunkIndex)
		}

		// Upload the chunk
		if err := uploadChunk(ctx, client, session, uploadID, chunkIndex, encryptedChunk); err != nil {
			return "", fmt.Errorf("failed to upload chunk %d: %w", chunkIndex, err)
		}

		chunkIndex++

		if verbose {
			progress := float64(chunkIndex) / float64(params.ChunkCount) * 100
			logVerbose("  Chunk %d/%d uploaded (%.1f%%)", chunkIndex, params.ChunkCount, progress)
		}

		if readErr == io.EOF || readErr == io.ErrUnexpectedEOF {
			break
		}
	}

	// Step 3: Finalize upload
	finalizePayload := map[string]interface{}{
		"upload_id":    uploadID,
		"total_chunks": chunkIndex,
	}

	finalizeResp, err := client.makeRequestWithSession("POST", "/api/uploads/"+uploadID+"/complete", finalizePayload, session)
	if err != nil {
		return "", fmt.Errorf("failed to finalize upload: %w", err)
	}
	completed = true

	fileID := finalizeResp.FileID
	if fileID == "" {
		if val, ok := finalizeResp.Data["file_id"].(string); ok {
			fileID = val
		}
	}
	if fileID == "" {
		return "", fmt.Errorf("server did not return file_id after finalization")
	}

	return fileID, nil
}

// uploadChunk sends a single encrypted chunk to the server as raw bytes.
// Computes SHA-256 of the encrypted chunk and sends it as X-Chunk-Hash header,
// as required by the server's UploadChunk handler.
func uploadChunk(ctx context.Context, client *HTTPClient, session *AuthSession, uploadID string, chunkIndex int64, data []byte) error {
	h := sha256.Sum256(data)
	chunkHash := hex.EncodeToString(h[:])

	url := fmt.Sprintf("%s/api/uploads/%s/chunks/%d", client.baseURL, uploadID, chunkIndex)

	doPost := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := ensureFreshSessionToken(client, session, jwtRefreshThreshold); err != nil {
			return err
		}
		req, err := http.NewRequestWithContext(ctx, "POST", url, bytes.NewReader(data))
		if err != nil {
			return fmt.Errorf("failed to create chunk request: %w", err)
		}
		req.Header.Set("Authorization", "Bearer "+session.AccessToken)
		req.Header.Set("Content-Type", "application/octet-stream")
		req.Header.Set("X-Chunk-Hash", chunkHash)
		req.ContentLength = int64(len(data))

		resp, err := client.client.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()

		if resp.StatusCode == http.StatusUnauthorized {
			if refreshErr := refreshAfterUnauthorized(client, session, resp.Body); refreshErr != nil {
				return refreshErr
			}
			req2, err2 := http.NewRequestWithContext(ctx, "POST", url, bytes.NewReader(data))
			if err2 != nil {
				return fmt.Errorf("failed to create chunk request: %w", err2)
			}
			req2.Header.Set("Authorization", "Bearer "+session.AccessToken)
			req2.Header.Set("Content-Type", "application/octet-stream")
			req2.Header.Set("X-Chunk-Hash", chunkHash)
			req2.ContentLength = int64(len(data))
			resp2, err2 := client.client.Do(req2)
			if err2 != nil {
				return err2
			}
			defer resp2.Body.Close()
			if resp2.StatusCode == http.StatusUnauthorized {
				return unauthorizedTransferError(session, resp2.Body)
			}
			if resp2.StatusCode != http.StatusOK && resp2.StatusCode != http.StatusCreated {
				body, _ := io.ReadAll(resp2.Body)
				return &httpStatusError{Status: resp2.StatusCode, Body: string(body)}
			}
			return nil
		}

		if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
			body, _ := io.ReadAll(resp.Body)
			return &httpStatusError{Status: resp.StatusCode, Body: string(body)}
		}
		return nil
	}

	return withTransferRetry(ctx, doPost, func(attempt int, err error, delay time.Duration) {
		logVerbose("  Chunk %d upload retry %d after %s: %v", chunkIndex, attempt, delay, err)
	})
}

// ============================================================
// DOWNLOAD COMMAND
// ============================================================

func handleDownloadCommand(client *HTTPClient, config *ClientConfig, args []string) error {
	fs := flag.NewFlagSet("download", flag.ExitOnError)
	var fileIDs multiStringFlag
	fs.Var(&fileIDs, "file-id", "File ID to download (repeatable)")
	outputPath := fs.String("output", "", "Exact output path for one listed --file-id (default: decrypted filename in the current directory, never replacing an existing entry)")
	outputDir := fs.String("output-dir", "", "Destination directory; required for multiple, --tags, and --all selections")
	tagsFilter := fs.String("tags", "", "Select all owner files matching these tags (client-side AND) then download")
	allFiles := fs.Bool("all", false, "Select every file in the vault (requires --output-dir)")
	dryRun := fs.Bool("dry-run", false, "List download targets without downloading")
	pageLimit := fs.Int("limit", 100, "Server page size while scanning for --tags or --all")
	passwordStdin := fs.Bool("password-stdin", false, "Read custom file password from stdin (one listed --file-id only)")

	fs.Usage = func() {
		fmt.Printf("Usage:\n" +
			"  arkfile-client download --file-id FILE_ID [--output PATH | --output-dir DIR] [--password-stdin]\n" +
			"  arkfile-client download --file-id ID [--file-id ID ...] --output-dir DIR\n" +
			"  arkfile-client download --tags TAGS --output-dir DIR [--dry-run]\n" +
			"  arkfile-client download --all --output-dir DIR [--dry-run]\n\n" +
			"Download and decrypt using streaming per-chunk AES-GCM.\n" +
			"Multi-file downloads are sequential. Custom-password files run after account-password files.\n" +
			"Files are published under reserved names and never replace existing entries in --output-dir.\n")
	}

	if err := fs.Parse(args); err != nil {
		return err
	}

	selection := ownerSelectionFlags{
		FileIDs:       fileIDs,
		Tags:          *tagsFilter,
		All:           *allFiles,
		Output:        *outputPath,
		OutputDir:     *outputDir,
		PasswordStdin: *passwordStdin,
	}
	if err := validateOwnerSelectionFlags(selection); err != nil {
		return err
	}
	defer withPasswordStdin(*passwordStdin)()

	session, err := requireSession(config)
	if err != nil {
		return err
	}

	var tagKey []byte
	if strings.TrimSpace(selection.Tags) != "" {
		tagKey = getOptionalAccountKey(client, session)
	}
	targets, err := resolveOwnerSelectionForSession(client, session, selection, *pageLimit, tagKey)
	clearBytes(tagKey)
	if errors.Is(err, errEmptyVault) {
		fmt.Println("No files in the vault; nothing to download.")
		return nil
	}
	if err != nil {
		return err
	}

	if *dryRun {
		for _, id := range targets {
			fmt.Println(id)
		}
		fmt.Printf("Dry run: %d file(s)\n", len(targets))
		return nil
	}

	if *outputDir != "" {
		if err := os.MkdirAll(*outputDir, 0o700); err != nil {
			return fmt.Errorf("failed to create output directory: %w", err)
		}
	}

	if !selection.singleExplicit() {
		return downloadOwnerFilesBatch(client, config, session, targets, *outputDir)
	}

	ctx, stop := interruptContext()
	defer stop()

	accountKey, err := requireAccountKey(client, config)
	if err != nil {
		return err
	}
	defer clearBytes(accountKey)

	var target *outputTarget
	defaultDir := "."
	if *outputPath != "" {
		target = exactOutputTarget(*outputPath)
	} else if *outputDir != "" {
		defaultDir = *outputDir
	}
	return downloadOneOwnerFile(ctx, client, session, accountKey, targets[0], target, defaultDir, nil)
}

// resolveOwnerSelectionForSession runs resolveOwnerSelection against the
// server listing. accountKey is only needed for --tags; the caller owns it.
func resolveOwnerSelectionForSession(client *HTTPClient, session *AuthSession, selection ownerSelectionFlags, pageLimit int, accountKey []byte) ([]string, error) {
	return resolveOwnerSelection(selection, session.Username, func() ([]ServerFileInfo, error) {
		listed, err := fetchAllOwnerFiles(client, session, pageLimit)
		if err != nil {
			return nil, err
		}
		return listed.Files, nil
	}, accountKey)
}

type batchPendingFile struct {
	FileID       string
	Filename     string
	PasswordType string
	Hint         string
	HintState    hintState
}

type batchFileOutcome struct {
	FileID       string
	Filename     string
	PasswordType string
	Reason       string
}

func downloadOwnerFilesBatch(client *HTTPClient, config *ClientConfig, session *AuthSession, fileIDs []string, outputDir string) error {
	ctx, stop := interruptContext()
	defer stop()

	accountKey, err := requireAccountKey(client, config)
	if err != nil {
		return err
	}
	defer clearBytes(accountKey)

	pending := make([]batchPendingFile, 0, len(fileIDs))
	for _, id := range fileIDs {
		meta, merr := fetchOwnerFileMeta(ctx, client, session, id)
		if merr != nil {
			fmt.Fprintf(os.Stderr, "[X] %s: failed to fetch metadata: %v\n", id, merr)
			continue
		}
		owner := meta.OwnerUsername
		if owner == "" {
			owner = session.Username
		}
		name := id + ".bin"
		if meta.EncryptedFilename != "" && meta.FilenameNonce != "" {
			if decrypted, derr := decryptMetadataField(
				meta.EncryptedFilename, meta.FilenameNonce, accountKey,
				id, crypto.AADFieldFilename, owner,
			); derr == nil && decrypted != "" {
				name = decrypted
			}
		}
		entry := batchPendingFile{
			FileID:       id,
			Filename:     name,
			PasswordType: meta.PasswordType,
		}
		if meta.PasswordType == "custom" {
			entry.Hint, entry.HintState = decryptPasswordHint(
				meta.EncryptedPasswordHint, meta.PasswordHintNonce, accountKey, id, owner,
			)
		}
		pending = append(pending, entry)
	}

	if len(pending) == 0 {
		return fmt.Errorf("no downloadable files in selection")
	}

	reserver, err := newOutputNameReserver(outputDir, "")
	if err != nil {
		return err
	}
	reserved := make(map[string]*outputTarget, len(pending))
	for _, p := range pending {
		reserved[p.FileID] = reservedOutputTarget(reserver, safeOwnerBasename(p.Filename, p.FileID+".bin"))
	}

	totals := runOwnerDownloadBatch(ctx, pending, batchDownloadOps{
		download: func(ctx context.Context, p batchPendingFile, customPass []byte) error {
			return downloadOneOwnerFile(ctx, client, session, accountKey, p.FileID, reserved[p.FileID], outputDir, customPass)
		},
		readCustom: func(ctx context.Context, prompt string) ([]byte, error) {
			return readPasswordWithTimeoutContext(ctx, prompt, PasswordTimeoutBatchCustom)
		},
		confirmRetry: func(failed, round int) bool {
			fmt.Printf("%d file(s) failed in round %d. Retry failed downloads? [y/N]: ", failed, round)
			var answer string
			if _, scanErr := fmt.Scanln(&answer); scanErr != nil {
				return false
			}
			return answer == "y" || answer == "Y" || answer == "yes" || answer == "YES"
		},
		targetPath: func(fileID string) string {
			return reserved[fileID].path()
		},
		stdinPasswords: passwordFromStdin,
	})

	fmt.Printf(
		"Batch download finished. Account succeeded: %d. Custom succeeded: %d. Unresolved failures: %d. Skipped: %d.\n",
		totals.AccountOK, totals.CustomOK, totals.Unresolved, totals.Skipped,
	)
	if totals.SessionEnded != "" {
		fmt.Printf("Aborted: %s\n", totals.SessionEnded)
		return fmt.Errorf("batch download stopped because the session ended")
	}
	if totals.Cancelled {
		return fmt.Errorf("batch download cancelled")
	}
	if totals.Unresolved > 0 || totals.Skipped > 0 {
		return fmt.Errorf("batch download incomplete")
	}
	return nil
}

// batchDownloadOps carries the side effects of an owner batch download, so the
// partition, prompt, retry, and cleanup rules can run without a server.
type batchDownloadOps struct {
	download       func(ctx context.Context, p batchPendingFile, customPass []byte) error
	readCustom     func(ctx context.Context, prompt string) ([]byte, error)
	confirmRetry   func(failed, round int) bool
	targetPath     func(fileID string) string
	stdinPasswords bool
}

// batchDownloadTotals summarizes a finished owner batch download.
type batchDownloadTotals struct {
	AccountOK    int
	CustomOK     int
	Unresolved   int
	Skipped      int
	Cancelled    bool
	LastFailures []batchFileOutcome
	// SessionEnded is the summary line when the server ended the login.
	SessionEnded string
}

// runOwnerDownloadBatch downloads account-password files first and
// custom-password files last in each round, retries only per-file failures for
// up to MaxBatchDownloadRounds rounds, and clears every custom password buffer
// after its attempt.
func runOwnerDownloadBatch(ctx context.Context, pending []batchPendingFile, ops batchDownloadOps) batchDownloadTotals {
	pendingByID := make(map[string]batchPendingFile, len(pending))
	for _, p := range pending {
		pendingByID[p.FileID] = p
	}

	work := append([]batchPendingFile(nil), pending...)
	var totals batchDownloadTotals

	for round := 1; round <= MaxBatchDownloadRounds && len(work) > 0; round++ {
		accountFirst := make([]batchPendingFile, 0, len(work))
		customLast := make([]batchPendingFile, 0, len(work))
		for _, p := range work {
			if p.PasswordType == "custom" {
				customLast = append(customLast, p)
			} else {
				accountFirst = append(accountFirst, p)
			}
		}

		var accountOK, accountFail, customOK, customFail []batchFileOutcome
		var skipped []batchFileOutcome
		abortRound := false
		priorSucceeded := func() bool {
			return totals.AccountOK+totals.CustomOK+len(accountOK)+len(customOK) > 0
		}

		for i, p := range accountFirst {
			if err := ctx.Err(); err != nil {
				abortRound = true
				for _, rest := range accountFirst[i:] {
					skipped = append(skipped, batchFileOutcome{
						FileID: rest.FileID, Filename: rest.Filename, PasswordType: rest.PasswordType, Reason: "cancelled",
					})
				}
				for _, rest := range customLast {
					skipped = append(skipped, batchFileOutcome{
						FileID: rest.FileID, Filename: rest.Filename, PasswordType: rest.PasswordType, Reason: "cancelled",
					})
				}
				break
			}
			if err := ops.download(ctx, p, nil); err != nil {
				reason := err.Error()
				if errors.Is(err, context.Canceled) || errors.Is(ctx.Err(), context.Canceled) {
					reason = "cancelled"
					abortRound = true
				} else if errors.Is(err, errAuthExpired) {
					reason = "session_ended"
					abortRound = true
					totals.SessionEnded = batchSessionEndedSummary(err, "downloaded", priorSucceeded(), len(accountFirst)-i-1+len(customLast))
				}
				accountFail = append(accountFail, batchFileOutcome{
					FileID: p.FileID, Filename: p.Filename, PasswordType: "account", Reason: reason,
				})
				fmt.Fprintf(os.Stderr, "[X] %s (%s): %s\n", sanitizeDisplayText(p.Filename), p.FileID, reason)
				if abortRound {
					for _, rest := range accountFirst[i+1:] {
						skipped = append(skipped, batchFileOutcome{
							FileID: rest.FileID, Filename: rest.Filename, PasswordType: rest.PasswordType, Reason: reason,
						})
					}
					for _, rest := range customLast {
						skipped = append(skipped, batchFileOutcome{
							FileID: rest.FileID, Filename: rest.Filename, PasswordType: rest.PasswordType, Reason: reason,
						})
					}
					break
				}
				continue
			}
			accountOK = append(accountOK, batchFileOutcome{
				FileID: p.FileID, Filename: p.Filename, PasswordType: "account",
			})
			fmt.Printf("[OK] %s -> %s\n", p.FileID, sanitizeDisplayText(ops.targetPath(p.FileID)))
		}

		if !abortRound {
			for i, p := range customLast {
				if err := ctx.Err(); err != nil {
					abortRound = true
					for _, rest := range customLast[i:] {
						skipped = append(skipped, batchFileOutcome{
							FileID: rest.FileID, Filename: rest.Filename, PasswordType: rest.PasswordType, Reason: "cancelled",
						})
					}
					break
				}

				displayName := sanitizeDisplayText(p.Filename)

				succeeded := false
				lastReason := "download_failed"

				for attempt := 1; attempt <= MaxBatchCustomPasswordAttempts; attempt++ {
					if err := ctx.Err(); err != nil {
						lastReason = "cancelled"
						abortRound = true
						break
					}

					customPass, perr := ops.readCustom(
						ctx,
						fmt.Sprintf("Enter custom password for '%s'%s (attempt %d/%d, wait up to 2 minutes): ",
							displayName, formatPromptHint(p.Hint, p.HintState), attempt, MaxBatchCustomPasswordAttempts),
					)
					if perr != nil {
						if errors.Is(perr, secureinput.ErrInputCancelled) || ctx.Err() != nil {
							lastReason = "cancelled"
							abortRound = true
							break
						}
						if strings.Contains(perr.Error(), "timed out") {
							lastReason = "prompt_timeout"
							fmt.Fprintf(os.Stderr, "[!] %s: password prompt timed out\n", displayName)
							continue
						}
						if ops.stdinPasswords || strings.Contains(perr.Error(), "no controlling terminal") {
							lastReason = "prompt_cancelled"
							fmt.Fprintf(os.Stderr, "[X] %s: custom password required interactively: %v\n", displayName, perr)
							break
						}
						lastReason = perr.Error()
						continue
					}

					derr := ops.download(ctx, p, customPass)
					clearBytes(customPass)
					if derr == nil {
						succeeded = true
						break
					}
					if errors.Is(derr, context.Canceled) || errors.Is(ctx.Err(), context.Canceled) {
						lastReason = "cancelled"
						abortRound = true
						break
					}
					if errors.Is(derr, errAuthExpired) {
						lastReason = "session_ended"
						abortRound = true
						totals.SessionEnded = batchSessionEndedSummary(derr, "downloaded", priorSucceeded(), len(customLast)-i-1)
						break
					}
					if strings.Contains(derr.Error(), "wrong password") || strings.Contains(derr.Error(), "unwrap FEK") {
						lastReason = "wrong_custom_password"
						fmt.Fprintf(os.Stderr, "[!] %s: wrong custom password (attempt %d/%d)\n", displayName, attempt, MaxBatchCustomPasswordAttempts)
						continue
					}
					lastReason = derr.Error()
					fmt.Fprintf(os.Stderr, "[X] %s (%s): %v\n", displayName, p.FileID, derr)
					break
				}

				if succeeded {
					customOK = append(customOK, batchFileOutcome{
						FileID: p.FileID, Filename: p.Filename, PasswordType: "custom",
					})
					fmt.Printf("[OK] %s -> %s\n", p.FileID, sanitizeDisplayText(ops.targetPath(p.FileID)))
				} else {
					customFail = append(customFail, batchFileOutcome{
						FileID: p.FileID, Filename: p.Filename, PasswordType: "custom", Reason: lastReason,
					})
					if lastReason == "cancelled" || lastReason == "session_ended" {
						for _, rest := range customLast[i+1:] {
							skipped = append(skipped, batchFileOutcome{
								FileID: rest.FileID, Filename: rest.Filename, PasswordType: rest.PasswordType, Reason: lastReason,
							})
						}
						break
					}
				}
			}
		}

		fmt.Printf("Round %d:\n", round)
		fmt.Printf("  Account password -- succeeded: %d, failed: %d\n", len(accountOK), len(accountFail))
		fmt.Printf("  Custom password -- succeeded: %d, failed: %d\n", len(customOK), len(customFail))
		if len(skipped) > 0 {
			fmt.Printf("  Skipped: %d\n", len(skipped))
		}
		for _, f := range append(append(accountFail, customFail...), skipped...) {
			fmt.Fprintf(os.Stderr, "  [X] %s: %s\n", sanitizeDisplayText(f.Filename), f.Reason)
		}

		totals.AccountOK += len(accountOK)
		totals.CustomOK += len(customOK)
		totals.Skipped += len(skipped)
		totals.LastFailures = append(append([]batchFileOutcome(nil), accountFail...), customFail...)

		failedOnly := append(append([]batchPendingFile(nil), batchOutcomesToPending(accountFail, pendingByID)...), batchOutcomesToPending(customFail, pendingByID)...)
		work = failedOnly

		if abortRound && totals.SessionEnded == "" {
			totals.Cancelled = true
		}
		if abortRound || len(work) == 0 || round >= MaxBatchDownloadRounds {
			break
		}

		if ops.stdinPasswords {
			fmt.Fprintf(os.Stderr, "[!] %d file(s) failed; not prompting for retry without a TTY interactive session.\n", len(work))
			break
		}
		if !ops.confirmRetry(len(work), round) {
			break
		}
	}

	totals.Unresolved = len(work)
	return totals
}

// batchOutcomesToPending returns the retryable failures, keeping each file's
// original pending entry (including its decrypted hint) when known.
func batchOutcomesToPending(outcomes []batchFileOutcome, pendingByID map[string]batchPendingFile) []batchPendingFile {
	out := make([]batchPendingFile, 0, len(outcomes))
	for _, o := range outcomes {
		if o.Reason == "cancelled" || o.Reason == "skipped" {
			continue
		}
		if original, ok := pendingByID[o.FileID]; ok {
			out = append(out, original)
			continue
		}
		out = append(out, batchPendingFile{
			FileID:       o.FileID,
			Filename:     o.Filename,
			PasswordType: o.PasswordType,
		})
	}
	return out
}

func fetchOwnerFileMeta(ctx context.Context, client *HTTPClient, session *AuthSession, fileID string) (*ServerFileInfo, error) {
	if err := ensureFreshSessionToken(client, session, jwtRefreshThreshold); err != nil {
		return nil, err
	}
	doMeta := func() (*http.Response, error) {
		metaReq, err := http.NewRequestWithContext(ctx, "GET", client.baseURL+"/api/files/"+fileID+"/meta", nil)
		if err != nil {
			return nil, err
		}
		metaReq.Header.Set("Authorization", "Bearer "+session.AccessToken)
		return client.client.Do(metaReq)
	}
	metaResp, err := doMeta()
	if err != nil {
		return nil, err
	}
	if metaResp.StatusCode == http.StatusUnauthorized {
		refreshErr := refreshAfterUnauthorized(client, session, metaResp.Body)
		metaResp.Body.Close()
		if refreshErr != nil {
			return nil, refreshErr
		}
		if metaResp, err = doMeta(); err != nil {
			return nil, err
		}
		if metaResp.StatusCode == http.StatusUnauthorized {
			unauthorizedErr := unauthorizedTransferError(session, metaResp.Body)
			metaResp.Body.Close()
			return nil, unauthorizedErr
		}
	}
	defer metaResp.Body.Close()
	if metaResp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("server returned HTTP %d", metaResp.StatusCode)
	}
	var fileMeta ServerFileInfo
	if err := decodeJSONResponse(metaResp, &fileMeta); err != nil {
		return nil, err
	}
	return &fileMeta, nil
}

func downloadOneOwnerFile(
	ctx context.Context,
	client *HTTPClient,
	session *AuthSession,
	accountKey []byte,
	fileID string,
	target *outputTarget,
	defaultDir string,
	injectedCustomPassword []byte,
) error {
	fileMeta, err := fetchOwnerFileMeta(ctx, client, session, fileID)
	if err != nil {
		return notStarted(fmt.Errorf("failed to fetch file metadata: %w", err))
	}

	ownerUsername := fileMeta.OwnerUsername
	if ownerUsername == "" {
		ownerUsername = session.Username
	}

	displayName := fileID + ".bin"
	if fileMeta.EncryptedFilename != "" && fileMeta.FilenameNonce != "" {
		decryptedName, derr := decryptMetadataField(
			fileMeta.EncryptedFilename, fileMeta.FilenameNonce, accountKey,
			fileID, crypto.AADFieldFilename, ownerUsername,
		)
		if derr != nil {
			logVerbose("Warning: failed to decrypt filename: %v", derr)
		} else if decryptedName != "" {
			displayName = decryptedName
		}
	}
	if target == nil {
		reserver, rerr := newOutputNameReserver(defaultDir, "")
		if rerr != nil {
			return fmt.Errorf("%w; pass --output instead", rerr)
		}
		target = reservedOutputTarget(reserver, safeOwnerBasename(displayName, fileID+".bin"))
	}
	displayName = sanitizeDisplayText(displayName)

	var kek []byte
	envelopeHeader, err := parseFEKEnvelopeHeader(fileMeta.EncryptedFEK)
	if err != nil {
		return fmt.Errorf("invalid owner FEK envelope: %w", err)
	}
	if fileMeta.PasswordType != "" && envelopeHeader.PasswordType() != fileMeta.PasswordType {
		return fmt.Errorf("owner FEK envelope key type does not match file metadata")
	}
	switch fileMeta.PasswordType {
	case "account", "":
		kek = accountKey
		accountSalt, saltErr := fetchAccountKDFSalt(client, session)
		if saltErr != nil {
			return saltErr
		}
		if !bytes.Equal(accountSalt, envelopeHeader.Salt) {
			return fmt.Errorf("owner FEK envelope salt does not match account metadata")
		}
	case "custom":
		ownsCustomPass := false
		var customPass []byte
		if len(injectedCustomPassword) > 0 {
			// Caller retains ownership and must clearBytes the injected buffer.
			// Batch callers show the hint in their own prompt.
			customPass = injectedCustomPassword
		} else {
			hint, state := decryptPasswordHint(
				fileMeta.EncryptedPasswordHint, fileMeta.PasswordHintNonce, accountKey, fileID, ownerUsername,
			)
			if state == hintPresent {
				fmt.Printf("Password hint: %s\n", sanitizeDisplayText(hint))
			} else if state == hintUndecryptable {
				fmt.Printf("[!] WARNING: Password hint could not be decrypted\n")
			}
			customPass, err = readPassword(fmt.Sprintf("Enter custom password for '%s': ", displayName))
			if err != nil {
				return fmt.Errorf("failed to read custom password: %w", err)
			}
			ownsCustomPass = true
		}
		if ownsCustomPass {
			defer clearBytes(customPass)
		}

		kek, err = crypto.DeriveCustomPasswordKey(customPass, envelopeHeader.Salt)
		if err != nil {
			return fmt.Errorf("failed to derive Custom Key: %w", err)
		}
		defer clearBytes(kek)
	default:
		return fmt.Errorf("unsupported password type: %s", fileMeta.PasswordType)
	}

	if fileMeta.EncryptedFEK == "" {
		return fmt.Errorf("file metadata missing encrypted FEK")
	}

	fek, _, err := unwrapFEK(fileMeta.EncryptedFEK, kek, fileID)
	if err != nil {
		return fmt.Errorf("failed to unwrap FEK (wrong password?): %w", err)
	}
	defer clearBytes(fek)

	logVerbose("Downloading %s (%s)...", displayName, formatFileSize(fileMeta.SizeBytes))

	var verifiedSHA256 string
	savedPath, err := target.write(func(outFile *os.File) error {
		if err := doChunkedDownload(ctx, client, session, fileID, fek, *fileMeta, outFile); err != nil {
			return fmt.Errorf("download failed: %w", err)
		}
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("download interrupted: %w", err)
		}

		if fileMeta.EncryptedSHA256 == "" || fileMeta.SHA256Nonce == "" {
			return nil
		}
		expectedSHA256, err := decryptMetadataField(
			fileMeta.EncryptedSHA256, fileMeta.SHA256Nonce, accountKey,
			fileID, crypto.AADFieldSha256, ownerUsername,
		)
		if err != nil {
			fmt.Printf("  [!] WARNING: Could not decrypt expected SHA-256: %v\n", err)
			return nil
		}
		actualSHA256, err := computeStreamingSHA256(outFile.Name())
		if err != nil {
			return fmt.Errorf("failed to compute SHA-256 of completed output: %w", err)
		}
		if actualSHA256 != expectedSHA256 {
			return fmt.Errorf("[FAIL] SHA-256 mismatch!\n  Expected: %s\n  Got:      %s\n  File may be corrupt", expectedSHA256, actualSHA256)
		}
		verifiedSHA256 = actualSHA256
		return nil
	})
	if err != nil {
		return err
	}

	fmt.Printf("Download complete!\n")
	fmt.Printf("  Saved to: %s\n", sanitizeDisplayText(savedPath))
	fmt.Printf("  Size: %s\n", formatFileSize(fileMeta.SizeBytes))
	if verifiedSHA256 != "" {
		fmt.Printf("  [OK] SHA-256 verified: %s\n", verifiedSHA256)
	}

	return nil
}

// doChunkedDownload streams chunks from the server and decrypts each one.
// fileID and meta.ChunkCount are bound into the per-chunk AAD so chunk
// swap / reorder / cross-file substitution / truncation all fail at the
// AEAD layer.
func doChunkedDownload(ctx context.Context, client *HTTPClient, session *AuthSession, fileID string, fek []byte, meta ServerFileInfo, outFile *os.File) error {
	chunkCount := meta.ChunkCount
	if chunkCount == 0 {
		chunkCount = 1
	}

	var encryptedChunkBuf []byte
	for i := int64(0); i < chunkCount; i++ {
		if err := ctx.Err(); err != nil {
			return err
		}

		var encryptedChunk []byte
		err := withTransferRetry(ctx, func() error {
			if err := ensureFreshSessionToken(client, session, jwtRefreshThreshold); err != nil {
				return err
			}
			chunkURL := fmt.Sprintf("%s/api/files/%s/chunks/%d", client.baseURL, fileID, i)
			chunkReq, err := http.NewRequestWithContext(ctx, "GET", chunkURL, nil)
			if err != nil {
				return fmt.Errorf("failed to create chunk request for chunk %d: %w", i, err)
			}
			chunkReq.Header.Set("Authorization", "Bearer "+session.AccessToken)

			chunkResp, err := client.client.Do(chunkReq)
			if err != nil {
				return err
			}
			defer chunkResp.Body.Close()

			if chunkResp.StatusCode == http.StatusUnauthorized {
				if refreshErr := refreshAfterUnauthorized(client, session, chunkResp.Body); refreshErr != nil {
					return refreshErr
				}
				chunkReq2, err2 := http.NewRequestWithContext(ctx, "GET", chunkURL, nil)
				if err2 != nil {
					return fmt.Errorf("failed to create chunk request for chunk %d: %w", i, err2)
				}
				chunkReq2.Header.Set("Authorization", "Bearer "+session.AccessToken)
				chunkResp2, err2 := client.client.Do(chunkReq2)
				if err2 != nil {
					return err2
				}
				defer chunkResp2.Body.Close()
				if chunkResp2.StatusCode == http.StatusUnauthorized {
					return unauthorizedTransferError(session, chunkResp2.Body)
				}
				if chunkResp2.StatusCode != http.StatusOK {
					return &httpStatusError{Status: chunkResp2.StatusCode, Body: fmt.Sprintf("chunk %d", i)}
				}
				encryptedChunk, err = readChunkBody(chunkResp2, encryptedChunkBuf)
				if err == nil {
					encryptedChunkBuf = encryptedChunk
				}
				return err
			}

			if chunkResp.StatusCode != http.StatusOK {
				return &httpStatusError{Status: chunkResp.StatusCode, Body: fmt.Sprintf("chunk %d", i)}
			}
			encryptedChunk, err = readChunkBody(chunkResp, encryptedChunkBuf)
			if err == nil {
				encryptedChunkBuf = encryptedChunk
			}
			return err
		}, func(attempt int, err error, delay time.Duration) {
			logVerbose("  Chunk %d download retry %d after %s: %v", i, attempt, delay, err)
		})
		if err != nil {
			return fmt.Errorf("failed to download chunk %d: %w", i, err)
		}

		// Decrypt the chunk with AAD = (file_id, chunk_index, total_chunks).
		plaintext, err := decryptChunk(encryptedChunk, fek, fileID, i, chunkCount)
		if err != nil {
			return fmt.Errorf("failed to decrypt chunk %d: %w", i, err)
		}

		// Write plaintext to output file
		if _, err := outFile.Write(plaintext); err != nil {
			clearBytes(plaintext)
			return fmt.Errorf("failed to write chunk %d to output: %w", i, err)
		}
		clearBytes(plaintext)
		clearBytes(encryptedChunk)

		if verbose {
			progress := float64(i+1) / float64(chunkCount) * 100
			logVerbose("  Chunk %d/%d (%.1f%%)", i+1, chunkCount, progress)
		}
	}

	return nil
}

// ============================================================
// LIST FILES COMMAND
// ============================================================

func handleListFilesCommand(client *HTTPClient, config *ClientConfig, args []string) error {
	fs := flag.NewFlagSet("list-files", flag.ExitOnError)
	jsonOutput := fs.Bool("json", false, "Output as JSON")
	rawOutput := fs.Bool("raw", false, "Output raw server response (no decryption)")
	tagsFilter := fs.String("tags", "", "Client-side AND filter by comma-separated tags after decrypt")
	limit := fs.Int("limit", 100, "Server page size while scanning the full owner list (default 100, max 500)")

	fs.Usage = func() {
		fmt.Printf("Usage: arkfile-client list-files [--json|--raw] [--tags TAGS] [--limit N]\n\n" +
			"List owner files. Walks cursor pages until the list is exhausted.\n" +
			"With --tags, filter client-side after decrypt (AND match).\n" +
			"--limit sets the server page size used while scanning, not a total-result cap.\n" +
			"--json emits decrypted tags as a string array ([] when untagged, null when unavailable).\n" +
			"--raw prints the merged opaque file list without inventing plaintext tags.\n")
	}

	if err := fs.Parse(args); err != nil {
		return err
	}

	var filterTags []string
	if strings.TrimSpace(*tagsFilter) != "" {
		parsed, perr := crypto.ParseFilterTags(*tagsFilter)
		if perr != nil {
			return fmt.Errorf("invalid --tags filter: %w", perr)
		}
		filterTags = parsed
	}

	session, err := requireSession(config)
	if err != nil {
		return err
	}

	fileList, err := fetchAllOwnerFiles(client, session, *limit)
	if err != nil {
		return err
	}

	if *rawOutput {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(fileList)
	}

	accountKey := getOptionalAccountKey(client, session)

	type listedFile struct {
		FileID        string
		Filename      string
		SizeBytes     int64
		SizeReadable  string
		UploadDate    string
		PasswordType  string
		ChunkCount    int64
		Tags          []string
		TagsAvailable bool
	}

	listed := make([]listedFile, 0, len(fileList.Files))
	for _, f := range fileList.Files {
		lf := listedFile{
			FileID:        f.FileID,
			Filename:      "[encrypted]",
			SizeBytes:     f.SizeBytes,
			SizeReadable:  f.SizeReadable,
			UploadDate:    f.UploadDate,
			PasswordType:  f.PasswordType,
			ChunkCount:    f.ChunkCount,
			Tags:          []string{},
			TagsAvailable: true,
		}
		owner := f.OwnerUsername
		if owner == "" {
			owner = session.Username
		}
		if accountKey != nil && f.EncryptedFilename != "" && f.FilenameNonce != "" {
			if name, derr := decryptMetadataField(
				f.EncryptedFilename, f.FilenameNonce, accountKey,
				f.FileID, crypto.AADFieldFilename, owner,
			); derr == nil {
				lf.Filename = name
			}
		}

		hasTagCipher := f.EncryptedTags != "" && f.TagsNonce != ""
		if !hasTagCipher {
			lf.Tags = []string{}
			lf.TagsAvailable = true
		} else if accountKey == nil {
			lf.Tags = nil
			lf.TagsAvailable = false
		} else if plaintext, derr := decryptMetadataField(
			f.EncryptedTags, f.TagsNonce, accountKey,
			f.FileID, crypto.AADFieldTags, owner,
		); derr != nil {
			lf.Tags = nil
			lf.TagsAvailable = false
		} else if plaintext == "" {
			lf.Tags = []string{}
			lf.TagsAvailable = true
		} else {
			lf.Tags = strings.Split(plaintext, ",")
			lf.TagsAvailable = true
		}

		listed = append(listed, lf)
	}

	visible := listed
	if len(filterTags) > 0 {
		filtered := make([]listedFile, 0, len(listed))
		skippedUndecryptable := 0
		for _, lf := range listed {
			if !lf.TagsAvailable {
				skippedUndecryptable++
				continue
			}
			if crypto.FileHasAllTags(lf.Tags, filterTags) {
				filtered = append(filtered, lf)
			}
		}
		visible = filtered
		if skippedUndecryptable > 0 {
			fmt.Fprintf(os.Stderr, "[!] Warning: %d file(s) could not be evaluated for the current tag filter\n", skippedUndecryptable)
		}
	}

	if *jsonOutput {
		type DecryptedFile struct {
			FileID       string   `json:"file_id"`
			Filename     string   `json:"filename"`
			SizeBytes    int64    `json:"size_bytes"`
			SizeReadable string   `json:"size_readable"`
			UploadDate   string   `json:"upload_date"`
			PasswordType string   `json:"password_type"`
			ChunkCount   int64    `json:"chunk_count"`
			Tags         []string `json:"tags"`
		}

		decryptedFiles := make([]DecryptedFile, 0, len(visible))
		for _, lf := range visible {
			df := DecryptedFile{
				FileID:       lf.FileID,
				Filename:     lf.Filename,
				SizeBytes:    lf.SizeBytes,
				SizeReadable: lf.SizeReadable,
				UploadDate:   lf.UploadDate,
				PasswordType: lf.PasswordType,
				ChunkCount:   lf.ChunkCount,
				Tags:         lf.Tags, // nil -> null; empty slice -> []
			}
			decryptedFiles = append(decryptedFiles, df)
		}

		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(decryptedFiles)
	}

	// Human-readable table output
	if len(visible) == 0 {
		if len(filterTags) > 0 {
			fmt.Println("No files matched the tag filter.")
		} else {
			fmt.Println("No files found.")
		}
		return nil
	}

	sep := strings.Repeat("-", 80)
	for i, lf := range visible {
		size := lf.SizeReadable
		if size == "" {
			size = formatFileSize(lf.SizeBytes)
		}

		fmt.Println(sep)
		fmt.Printf("File %d of %d\n", i+1, len(visible))
		fmt.Printf("  File ID:   %s\n", lf.FileID)
		fmt.Printf("  Filename:  %s\n", sanitizeDisplayText(lf.Filename))
		fmt.Printf("  Size:      %s\n", size)
		fmt.Printf("  Uploaded:  %s\n", lf.UploadDate)
		fmt.Printf("  Type:      %s\n", lf.PasswordType)
		if !lf.TagsAvailable {
			fmt.Printf("  Tags:      [unavailable]\n")
		} else if len(lf.Tags) == 0 {
			fmt.Printf("  Tags:      (none)\n")
		} else {
			fmt.Printf("  Tags:      %s\n", sanitizeDisplayText(strings.Join(lf.Tags, ", ")))
		}
	}

	if len(filterTags) > 0 {
		fmt.Printf("\nShowing: %d of %d files\n", len(visible), len(listed))
	} else {
		fmt.Printf("\nTotal: %d files\n", len(visible))
	}

	return nil
}

// ============================================================
// TAGS COMMANDS (post-upload single-tag mutation)
// ============================================================

func handleTagsCommand(client *HTTPClient, config *ClientConfig, args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("subcommand required: add, remove, replace")
	}

	subcommand := args[0]
	subArgs := args[1:]

	switch subcommand {
	case "add":
		return handleTagsAdd(client, config, subArgs)
	case "remove":
		return handleTagsRemove(client, config, subArgs)
	case "replace":
		return handleTagsReplace(client, config, subArgs)
	default:
		return fmt.Errorf("unknown tags subcommand: %s (use add, remove, or replace)", subcommand)
	}
}

func handleTagsAdd(client *HTTPClient, config *ClientConfig, args []string) error {
	fs := flag.NewFlagSet("tags add", flag.ExitOnError)
	fileID := fs.String("file-id", "", "File ID to update")
	fs.Usage = func() {
		fmt.Printf("Usage: arkfile-client tags add --file-id FILE_ID TAGS\n\n" +
			"Add one owner tag or a comma-separated list (spaces around commas are trimmed).\n" +
			"Tags are encrypted under the Account Key. Example: 'Food, activity, FUN'\n")
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *fileID == "" {
		return fmt.Errorf("--file-id is required")
	}
	pos := fs.Args()
	if len(pos) != 1 {
		return fmt.Errorf("exactly one TAGS argument is required (one tag or comma-separated list)")
	}
	return mutateFileTags(client, config, *fileID, "add", strings.TrimSpace(pos[0]), "")
}

func handleTagsRemove(client *HTTPClient, config *ClientConfig, args []string) error {
	fs := flag.NewFlagSet("tags remove", flag.ExitOnError)
	fileID := fs.String("file-id", "", "File ID to update")
	fs.Usage = func() {
		fmt.Printf("Usage: arkfile-client tags remove --file-id FILE_ID TAG\n\n" +
			"Remove one owner tag from a file (case-insensitive match).\n")
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *fileID == "" {
		return fmt.Errorf("--file-id is required")
	}
	pos := fs.Args()
	if len(pos) != 1 {
		return fmt.Errorf("exactly one TAG argument is required")
	}
	return mutateFileTags(client, config, *fileID, "remove", strings.TrimSpace(pos[0]), "")
}

func handleTagsReplace(client *HTTPClient, config *ClientConfig, args []string) error {
	fs := flag.NewFlagSet("tags replace", flag.ExitOnError)
	fileID := fs.String("file-id", "", "File ID to update")
	fs.Usage = func() {
		fmt.Printf("Usage: arkfile-client tags replace --file-id FILE_ID OLD_TAG NEW_TAG\n\n" +
			"Replace one owner tag in place (casing-only replacement is allowed).\n")
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *fileID == "" {
		return fmt.Errorf("--file-id is required")
	}
	pos := fs.Args()
	if len(pos) != 2 {
		return fmt.Errorf("exactly two arguments are required: OLD_TAG NEW_TAG")
	}
	return mutateFileTags(client, config, *fileID, "replace", strings.TrimSpace(pos[0]), strings.TrimSpace(pos[1]))
}

type fileTagsState struct {
	FileID        string
	OwnerUsername string
	Tags          []string
	TagsAvailable bool
	TagsRevision  int64
}

func fetchFileTagsState(client *HTTPClient, session *AuthSession, accountKey []byte, fileID string) (*fileTagsState, error) {
	req, err := http.NewRequest("GET", client.baseURL+"/api/files/"+fileID+"/meta", nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create metadata request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+session.AccessToken)

	resp, err := client.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch file metadata: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("failed to fetch file metadata: HTTP %d", resp.StatusCode)
	}

	var meta ServerFileInfo
	if err := decodeJSONResponse(resp, &meta); err != nil {
		return nil, fmt.Errorf("failed to decode file metadata: %w", err)
	}

	owner := meta.OwnerUsername
	if owner == "" {
		owner = session.Username
	}
	state := &fileTagsState{
		FileID:        fileID,
		OwnerUsername: owner,
		Tags:          []string{},
		TagsAvailable: true,
		TagsRevision:  meta.TagsRevision,
	}
	if meta.EncryptedTags == "" || meta.TagsNonce == "" {
		return state, nil
	}
	plaintext, derr := decryptMetadataField(
		meta.EncryptedTags, meta.TagsNonce, accountKey,
		fileID, crypto.AADFieldTags, owner,
	)
	if derr != nil {
		state.Tags = nil
		state.TagsAvailable = false
		return state, nil
	}
	if plaintext != "" {
		state.Tags = strings.Split(plaintext, ",")
	}
	return state, nil
}

func putFileTags(client *HTTPClient, session *AuthSession, fileID, encTags, tagsNonce string, expectedRevision int64) (int64, error) {
	payload := map[string]interface{}{
		"encrypted_tags":    encTags,
		"tags_nonce":        tagsNonce,
		"expected_revision": expectedRevision,
	}
	resp, err := client.makeRequestWithSession("PUT", "/api/files/"+fileID+"/tags", payload, session)
	if err != nil {
		if resp != nil && (resp.Error == "tags_revision_conflict" ||
			strings.Contains(err.Error(), "tags_revision_conflict")) {
			return 0, errTagsRevisionConflict
		}
		return 0, err
	}
	rev := int64(0)
	if resp.Data != nil {
		switch v := resp.Data["tags_revision"].(type) {
		case float64:
			rev = int64(v)
		case json.Number:
			n, _ := v.Int64()
			rev = n
		case int64:
			rev = v
		case int:
			rev = int64(v)
		}
	}
	return rev, nil
}

var errTagsRevisionConflict = fmt.Errorf("tags_revision_conflict")

func mutateFileTags(client *HTTPClient, config *ClientConfig, fileID, kind, tagA, tagB string) error {
	session, err := requireSession(config)
	if err != nil {
		return err
	}
	accountKey, err := requireAccountKey(client, config)
	if err != nil {
		return err
	}
	defer clearBytes(accountKey)

	params := crypto.GetFileTagsParams()
	if kind == "add" || kind == "remove" {
		if err := crypto.ValidateTagSyntax(tagA, params.MaxTagLength); err != nil {
			return fmt.Errorf("invalid tag: %w", err)
		}
	}
	if kind == "replace" {
		if err := crypto.ValidateTagSyntax(tagA, params.MaxTagLength); err != nil {
			return fmt.Errorf("invalid OLD_TAG: %w", err)
		}
		if err := crypto.ValidateTagSyntax(tagB, params.MaxTagLength); err != nil {
			return fmt.Errorf("invalid NEW_TAG: %w", err)
		}
	}

	state, err := fetchFileTagsState(client, session, accountKey, fileID)
	if err != nil {
		return err
	}
	if !state.TagsAvailable {
		return fmt.Errorf("could not decrypt current tags")
	}

	updated, err := applyTagMutation(client, session, accountKey, state, kind, tagA, tagB, true)
	if err != nil {
		return err
	}

	switch kind {
	case "add":
		fmt.Printf("Tags updated. Tags: %s (revision %d)\n", formatTagsDisplay(updated.Tags), updated.TagsRevision)
	case "remove":
		fmt.Printf("Tag removed. Tags: %s (revision %d)\n", formatTagsDisplay(updated.Tags), updated.TagsRevision)
	case "replace":
		fmt.Printf("Tag replaced. Tags: %s (revision %d)\n", formatTagsDisplay(updated.Tags), updated.TagsRevision)
	}
	return nil
}

func formatTagsDisplay(tags []string) string {
	if len(tags) == 0 {
		return "(none)"
	}
	return sanitizeDisplayText(strings.Join(tags, ", "))
}

func applyTagMutation(
	client *HTTPClient,
	session *AuthSession,
	accountKey []byte,
	state *fileTagsState,
	kind, tagA, tagB string,
	allowRetry bool,
) (*fileTagsState, error) {
	working := *state
	working.Tags = append([]string(nil), state.Tags...)

	var nextTags []string
	var merr error
	switch kind {
	case "add":
		// tagA may be one tag or a comma-separated list (spaces around commas trimmed).
		nextTags, merr = crypto.ParseAndAddTags(working.Tags, tagA)
		if merr == nil && crypto.SerializeTags(nextTags) == crypto.SerializeTags(working.Tags) {
			return &working, nil
		}
	case "remove":
		if !crypto.TagPresent(working.Tags, tagA) {
			return &working, nil
		}
		nextTags = crypto.RemoveTag(working.Tags, tagA)
	case "replace":
		nextTags, merr = crypto.ReplaceTag(working.Tags, tagA, tagB)
	default:
		return nil, fmt.Errorf("unknown tag mutation: %s", kind)
	}
	if merr != nil {
		return nil, merr
	}

	encTags, tagsNonce, err := encryptTags(crypto.SerializeTags(nextTags), accountKey, working.FileID, working.OwnerUsername)
	if err != nil {
		return nil, err
	}
	// Final tag removal: PUT both fields as empty strings.
	if len(nextTags) == 0 {
		encTags = ""
		tagsNonce = ""
	}

	newRev, err := putFileTags(client, session, working.FileID, encTags, tagsNonce, working.TagsRevision)
	if err == nil {
		working.Tags = nextTags
		working.TagsRevision = newRev
		working.TagsAvailable = true
		return &working, nil
	}
	if !errors.Is(err, errTagsRevisionConflict) || !allowRetry {
		if errors.Is(err, errTagsRevisionConflict) {
			return nil, fmt.Errorf("tags revision conflict; reload and retry")
		}
		return nil, err
	}

	refreshed, rerr := fetchFileTagsState(client, session, accountKey, working.FileID)
	if rerr != nil {
		return nil, fmt.Errorf("tags changed and could not be reloaded: %w", rerr)
	}
	if !refreshed.TagsAvailable {
		return nil, fmt.Errorf("tags changed and could not be reloaded")
	}
	if kind == "add" {
		wanted, perr := crypto.ParseTagList(tagA)
		if perr == nil && len(wanted) > 0 {
			allPresent := true
			for _, t := range wanted {
				if !crypto.TagPresent(refreshed.Tags, t) {
					allPresent = false
					break
				}
			}
			if allPresent {
				return refreshed, nil
			}
		}
	}
	if kind == "remove" && !crypto.TagPresent(refreshed.Tags, tagA) {
		return refreshed, nil
	}
	if kind == "replace" && !crypto.TagPresent(refreshed.Tags, tagA) {
		return nil, fmt.Errorf("tags changed; the original tag is no longer present")
	}
	return applyTagMutation(client, session, accountKey, refreshed, kind, tagA, tagB, false)
}

// ============================================================
// SHARE COMMANDS
// ============================================================

// ShareInfo represents share metadata from server
type ShareInfo struct {
	ShareID       string      `json:"share_id"`
	FileID        string      `json:"file_id"`
	ShareURL      string      `json:"share_url"`
	CreatedAt     string      `json:"created_at"`
	ExpiresAt     interface{} `json:"expires_at"`
	RevokedAt     interface{} `json:"revoked_at"`
	RevokedReason interface{} `json:"revoked_reason"`
	AccessCount   int         `json:"access_count"`
	MaxAccesses   interface{} `json:"max_accesses"`
	SizeBytes     int64       `json:"size_bytes"`
	IsActive      bool        `json:"is_active"`
}

type ShareListResponse struct {
	Shares   []ShareInfo `json:"shares"`
	Limit    int         `json:"limit"`
	Offset   int         `json:"offset"`
	Returned int         `json:"returned"`
	HasMore  bool        `json:"has_more"`
}

type FileMetadataBatchResponse struct {
	Files   map[string]ServerFileInfo `json:"files"`
	Missing []string                  `json:"missing"`
}

type EnrichedShareInfo struct {
	ShareID           string `json:"share_id"`
	FileID            string `json:"file_id"`
	ShareURL          string `json:"share_url"`
	CreatedAt         string `json:"created_at"`
	ExpiresAt         string `json:"expires_at,omitempty"`
	RevokedAt         string `json:"revoked_at,omitempty"`
	RevokedReason     string `json:"revoked_reason,omitempty"`
	AccessCount       int    `json:"access_count"`
	MaxAccesses       *int   `json:"max_accesses,omitempty"`
	SizeBytes         int64  `json:"size_bytes"`
	IsActive          bool   `json:"is_active"`
	PasswordType      string `json:"password_type,omitempty"`
	FilenameLocal     string `json:"filename_local,omitempty"`
	SizeBytesLocal    int64  `json:"size_bytes_local,omitempty"`
	SizeReadableLocal string `json:"size_readable_local,omitempty"`
	SHA256Local       string `json:"sha256_local,omitempty"`
	MetadataDecrypted bool   `json:"metadata_decrypted"`
}

func handleShareCommand(client *HTTPClient, config *ClientConfig, args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("subcommand required: create, list, revoke, download")
	}

	subcommand := args[0]
	subArgs := args[1:]

	switch subcommand {
	case "create":
		return handleShareCreate(client, config, subArgs)
	case "list":
		return handleShareList(client, config, subArgs)
	case "revoke":
		return handleShareRevoke(client, config, subArgs)
	case "download":
		return handleShareDownload(client, config, subArgs)
	default:
		return fmt.Errorf("unknown share subcommand: %s (use create, list, revoke, or download)", subcommand)
	}
}

// parseDuration parses a human-friendly duration string like "2m", "24h", "7d"
// into minutes. Supported suffixes: m (minutes), h (hours), d (days).
// Returns 0 for empty string or "0" (no expiry).
func parseDuration(s string) (int, error) {
	s = strings.TrimSpace(s)
	if s == "" || s == "0" {
		return 0, nil
	}

	if len(s) < 2 {
		return 0, fmt.Errorf("invalid duration format: %q (use e.g. 2m, 24h, 7d)", s)
	}

	unit := s[len(s)-1]
	numStr := s[:len(s)-1]

	var num int
	if _, err := fmt.Sscanf(numStr, "%d", &num); err != nil {
		return 0, fmt.Errorf("invalid duration number: %q", numStr)
	}
	if num < 0 {
		return 0, fmt.Errorf("duration must be non-negative")
	}

	switch unit {
	case 'm':
		return num, nil
	case 'h':
		return num * 60, nil
	case 'd':
		return num * 60 * 24, nil
	default:
		return 0, fmt.Errorf("invalid duration unit %q (use m, h, or d)", string(unit))
	}
}

func handleShareCreate(client *HTTPClient, config *ClientConfig, args []string) error {
	fs := flag.NewFlagSet("share create", flag.ExitOnError)
	fileID := fs.String("file-id", "", "File ID to share")
	expiresStr := fs.String("expires", "24h", "Share expiry duration (e.g. 2m, 24h, 7d; 0 = no expiry)")
	maxDownloads := fs.Int("max-downloads", 0, "Maximum download count (0 = unlimited)")
	passwordStdin := fs.Bool("password-stdin", false, "Read passwords from stdin (custom file password if needed, then share password)")

	if err := fs.Parse(args); err != nil {
		return err
	}
	defer withPasswordStdin(*passwordStdin)()

	// Parse duration string into minutes
	expiresMinutes, err := parseDuration(*expiresStr)
	if err != nil {
		return fmt.Errorf("invalid --expires value: %w", err)
	}

	if *fileID == "" {
		return fmt.Errorf("--file-id is required")
	}

	session, err := requireSession(config)
	if err != nil {
		return err
	}

	accountKey, err := requireAccountKey(client, config)
	if err != nil {
		return err
	}
	defer clearBytes(accountKey)

	// Fetch file metadata to get encrypted FEK and metadata
	metaReq, err := http.NewRequest("GET", client.baseURL+"/api/files/"+*fileID+"/meta", nil)
	if err != nil {
		return fmt.Errorf("failed to create metadata request: %w", err)
	}
	metaReq.Header.Set("Authorization", "Bearer "+session.AccessToken)

	metaResp, err := client.client.Do(metaReq)
	if err != nil {
		return fmt.Errorf("failed to fetch file metadata: %w", err)
	}
	defer metaResp.Body.Close()

	if metaResp.StatusCode != http.StatusOK {
		return fmt.Errorf("server returned HTTP %d for metadata", metaResp.StatusCode)
	}

	var fileMeta ServerFileInfo
	if err := decodeJSONResponse(metaResp, &fileMeta); err != nil {
		return fmt.Errorf("failed to decode file metadata: %w", err)
	}

	// Owner endpoint: owner_username == authenticated user. Fall back to
	// session.Username if the server response omits it.
	ownerUsername := fileMeta.OwnerUsername
	if ownerUsername == "" {
		ownerUsername = session.Username
	}

	// Determine source KEK to unwrap the FEK
	var sourceKEK []byte
	envelopeHeader, err := parseFEKEnvelopeHeader(fileMeta.EncryptedFEK)
	if err != nil {
		return fmt.Errorf("invalid owner FEK envelope: %w", err)
	}
	if fileMeta.PasswordType != "" && envelopeHeader.PasswordType() != fileMeta.PasswordType {
		return fmt.Errorf("owner FEK envelope key type does not match file metadata")
	}
	switch fileMeta.PasswordType {
	case "account", "":
		sourceKEK = accountKey
		accountSalt, saltErr := fetchAccountKDFSalt(client, session)
		if saltErr != nil {
			return saltErr
		}
		if !bytes.Equal(accountSalt, envelopeHeader.Salt) {
			return fmt.Errorf("owner FEK envelope salt does not match account metadata")
		}
	case "custom":
		if fileMeta.EncryptedPasswordHint != "" && fileMeta.PasswordHintNonce != "" {
			if hintText, herr := decryptMetadataField(
				fileMeta.EncryptedPasswordHint, fileMeta.PasswordHintNonce, accountKey,
				*fileID, crypto.AADFieldPasswordHint, ownerUsername,
			); herr == nil && hintText != "" {
				fmt.Printf("Password hint: %s\n", sanitizeDisplayText(hintText))
			} else if herr != nil {
				logVerbose("Warning: failed to decrypt password hint: %v", herr)
			}
		}
		customPass, err := readPassword("Enter custom password for this file: ")
		if err != nil {
			return fmt.Errorf("failed to read custom password: %w", err)
		}
		defer clearBytes(customPass)
		sourceKEK, err = crypto.DeriveCustomPasswordKey(customPass, envelopeHeader.Salt)
		if err != nil {
			return fmt.Errorf("failed to derive Custom Key: %w", err)
		}
		defer clearBytes(sourceKEK)
	default:
		return fmt.Errorf("unsupported password type: %s", fileMeta.PasswordType)
	}

	// Unwrap FEK. fileID is bound into the FEK envelope AAD
	fek, _, err := unwrapFEK(fileMeta.EncryptedFEK, sourceKEK, *fileID)
	if err != nil {
		return fmt.Errorf("failed to unwrap FEK: %w", err)
	}
	defer clearBytes(fek)

	// Decrypt plaintext filename and SHA-256 (always encrypted with account key).

	filename := "[unknown]"
	if fileMeta.EncryptedFilename != "" && fileMeta.FilenameNonce != "" {
		if name, err := decryptMetadataField(
			fileMeta.EncryptedFilename, fileMeta.FilenameNonce, accountKey,
			*fileID, crypto.AADFieldFilename, ownerUsername,
		); err == nil {
			filename = name
		} else {
			logVerbose("Warning: could not decrypt filename: %v", err)
		}
	}

	sha256hex := ""
	if fileMeta.EncryptedSHA256 != "" && fileMeta.SHA256Nonce != "" {
		if hash, err := decryptMetadataField(
			fileMeta.EncryptedSHA256, fileMeta.SHA256Nonce, accountKey,
			*fileID, crypto.AADFieldSha256, ownerUsername,
		); err == nil {
			sha256hex = hash
		} else {
			logVerbose("Warning: could not decrypt SHA-256: %v", err)
		}
	}

	// Generate client-side share ID: 32 random bytes -> base64url without padding (43 chars)
	// Retry if first character is '-' or '_' to avoid issues with shell tools and URL parsers.
	// Probability of retry: 2/64 (~3%), so this almost always succeeds on the first attempt.
	var shareID string
	shareIDBytes := make([]byte, 32)
	for {
		if _, err := rand.Read(shareIDBytes); err != nil {
			return fmt.Errorf("failed to generate share ID: %w", err)
		}
		shareID = base64URLEncode(shareIDBytes)
		if shareID[0] != '-' && shareID[0] != '_' {
			break
		}
	}

	// Generate download token
	downloadToken, err := crypto.GenerateDownloadToken()
	if err != nil {
		return fmt.Errorf("failed to generate download token: %w", err)
	}

	// Always prompt for share password (shares require password per design)
	sharePass, err := readPasswordWithStrengthCheck("Enter share password: ", "share")
	if err != nil {
		return fmt.Errorf("failed to read share password: %w", err)
	}
	defer clearBytes(sharePass)

	// Generate share salt and derive share KEK
	saltB64, err := crypto.GenerateShareSalt()
	if err != nil {
		return fmt.Errorf("failed to generate share salt: %w", err)
	}

	shareKEK, err := crypto.DeriveShareKey(string(sharePass), saltB64)
	if err != nil {
		return fmt.Errorf("failed to derive share KEK: %w", err)
	}
	defer clearBytes(shareKEK)

	// Build the ShareEnvelope JSON: {fek, download_token, filename, size_bytes, sha256}
	envelopeJSON, err := crypto.CreateShareEnvelope(fek, downloadToken, filename, fileMeta.SizeBytes, sha256hex)
	if err != nil {
		return fmt.Errorf("failed to create share envelope: %w", err)
	}

	// Encrypt envelope with AES-GCM-AAD, binding it to this specific share_id + file_id
	aad := crypto.CreateAAD(shareID, *fileID)
	encryptedEnvelope, err := crypto.EncryptGCMWithAAD(envelopeJSON, shareKEK, aad)
	if err != nil {
		return fmt.Errorf("failed to encrypt share envelope: %w", err)
	}

	// Encode encrypted envelope and download token for server storage
	encryptedEnvelopeB64 := encodeBase64(encryptedEnvelope)
	downloadTokenB64 := encodeBase64(downloadToken)

	// Hash the download token for server-side verification
	downloadTokenHash, err := crypto.HashDownloadToken(downloadTokenB64)
	if err != nil {
		return fmt.Errorf("failed to hash download token: %w", err)
	}

	// Build the request payload matching the server's ShareRequest struct
	sharePayload := map[string]interface{}{
		"share_id":            shareID,
		"file_id":             *fileID,
		"salt":                saltB64,
		"encrypted_envelope":  encryptedEnvelopeB64,
		"download_token_hash": downloadTokenHash,
	}

	if *maxDownloads > 0 {
		sharePayload["max_accesses"] = *maxDownloads
	}

	if expiresMinutes > 0 {
		sharePayload["expires_after_minutes"] = expiresMinutes
	}

	createResp, err := client.makeRequest("POST", "/api/shares", sharePayload, session.AccessToken)
	if err != nil {
		return fmt.Errorf("failed to create share: %w", err)
	}

	shareURL := ""
	if val, ok := createResp.Data["share_url"].(string); ok {
		shareURL = val
	}

	fmt.Printf("Share created!\n")
	fmt.Printf("  File: %s\n", sanitizeDisplayText(filename))
	fmt.Printf("  Share ID: %s\n", shareID)
	if shareURL != "" {
		fmt.Printf("  Share URL: %s\n", shareURL)
	}
	if expiresMinutes > 0 {
		fmt.Printf("  Expires: %s\n", time.Now().Add(time.Duration(expiresMinutes)*time.Minute).Format("2006-01-02 15:04:05"))
	} else {
		fmt.Printf("  Expires: never\n")
	}
	fmt.Printf("  Password protected: yes\n")

	return nil
}

func handleShareList(client *HTTPClient, config *ClientConfig, args []string) error {
	fs := flag.NewFlagSet("share list", flag.ExitOnError)
	jsonOutput := fs.Bool("json", false, "Output as JSON")
	rawOutput := fs.Bool("raw", false, "Output raw server response (no metadata enrichment)")
	limit := fs.Int("limit", 100, "Maximum number of shares to list")
	offset := fs.Int("offset", 0, "Offset for pagination")

	if err := fs.Parse(args); err != nil {
		return err
	}

	session, err := requireSession(config)
	if err != nil {
		return err
	}

	url := fmt.Sprintf("/api/shares?limit=%d&offset=%d", *limit, *offset)
	req, err := http.NewRequest("GET", client.baseURL+url, nil)
	if err != nil {
		return fmt.Errorf("failed to create request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+session.AccessToken)

	resp, err := client.client.Do(req)
	if err != nil {
		return fmt.Errorf("failed to fetch shares: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return fmt.Errorf("failed to read response: %w", err)
	}

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("server returned HTTP %d: %s", resp.StatusCode, string(body))
	}

	if *rawOutput {
		fmt.Println(string(body))
		return nil
	}

	var sharesResp ShareListResponse
	if err := json.Unmarshal(body, &sharesResp); err != nil {
		return fmt.Errorf("failed to decode share list: %w", err)
	}

	enrichedShares := make([]EnrichedShareInfo, 0)
	if len(sharesResp.Shares) > 0 {
		enrichedShares, err = enrichShareList(client, session, sharesResp.Shares)
		if err != nil {
			return err
		}
	}

	if *jsonOutput {
		output := map[string]interface{}{
			"shares":   enrichedShares,
			"limit":    sharesResp.Limit,
			"offset":   sharesResp.Offset,
			"returned": sharesResp.Returned,
			"has_more": sharesResp.HasMore,
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(output)
	}

	if len(enrichedShares) == 0 {
		fmt.Println("No shares found.")
		return nil
	}

	sep := strings.Repeat("-", 80)
	for i, s := range enrichedShares {
		fmt.Println(sep)
		fmt.Printf("Share %d of %d\n", i+1, len(enrichedShares))
		fmt.Printf("  Share ID:  %s\n", s.ShareID)
		fmt.Printf("  File ID:   %s\n", s.FileID)

		expires := "never"
		if s.ExpiresAt != "" {
			expires = s.ExpiresAt
		}
		fmt.Printf("  Expires:   %s\n", expires)

		downloads := fmt.Sprintf("%d", s.AccessCount)
		if s.MaxAccesses != nil && *s.MaxAccesses > 0 {
			downloads = fmt.Sprintf("%d / %d", s.AccessCount, *s.MaxAccesses)
		}
		fmt.Printf("  Downloads: %s\n", downloads)

		active := "yes"
		if !s.IsActive {
			active = "no"
		}
		fmt.Printf("  Active:    %s\n", active)

		if s.RevokedAt != "" {
			reason := s.RevokedReason
			if reason == "" {
				reason = "unknown"
			}
			fmt.Printf("  Revoked:   %s (reason: %s)\n", s.RevokedAt, reason)
		}

		fmt.Printf("  Filename:  %s\n", sanitizeDisplayText(defaultString(s.FilenameLocal, "[encrypted]")))
		fmt.Printf("  Size:      %s\n", defaultString(s.SizeReadableLocal, formatFileSize(s.SizeBytes)))
		fmt.Printf("  SHA-256:   %s\n", defaultString(s.SHA256Local, "[encrypted]"))
		fmt.Printf("  Type:      %s\n", defaultString(s.PasswordType, "unknown"))
		fmt.Printf("  URL:       %s\n", s.ShareURL)
	}
	fmt.Println(sep)

	if sharesResp.HasMore {
		fmt.Printf("\nShowing %d shares starting at offset %d. More results available.\n", sharesResp.Returned, sharesResp.Offset)
	} else {
		fmt.Printf("\nTotal shown: %d shares\n", sharesResp.Returned)
	}

	return nil
}

func enrichShareList(client *HTTPClient, session *AuthSession, shares []ShareInfo) ([]EnrichedShareInfo, error) {
	fileIDs := collectShareFileIDs(shares)
	metadataByFileID, err := fetchMetadataBatchForShares(client, session, fileIDs)
	if err != nil {
		return nil, err
	}

	accountKey := getOptionalAccountKey(client, session)

	enriched := make([]EnrichedShareInfo, 0, len(shares))
	for _, share := range shares {
		item := EnrichedShareInfo{
			ShareID:           share.ShareID,
			FileID:            share.FileID,
			ShareURL:          share.ShareURL,
			CreatedAt:         share.CreatedAt,
			AccessCount:       share.AccessCount,
			SizeBytes:         share.SizeBytes,
			IsActive:          share.IsActive,
			FilenameLocal:     "[encrypted]",
			SizeBytesLocal:    share.SizeBytes,
			SizeReadableLocal: formatFileSize(share.SizeBytes),
		}

		if expStr, ok := share.ExpiresAt.(string); ok {
			item.ExpiresAt = expStr
		}
		if revokedStr, ok := share.RevokedAt.(string); ok {
			item.RevokedAt = revokedStr
		}
		if reasonStr, ok := share.RevokedReason.(string); ok {
			item.RevokedReason = reasonStr
		}
		if maxF, ok := share.MaxAccesses.(float64); ok {
			max := int(maxF)
			item.MaxAccesses = &max
		}

		if meta, ok := metadataByFileID[share.FileID]; ok {
			item.PasswordType = meta.PasswordType
			if meta.SizeBytes > 0 {
				item.SizeBytes = meta.SizeBytes
				item.SizeBytesLocal = meta.SizeBytes
				item.SizeReadableLocal = formatFileSize(meta.SizeBytes)
			}

			if accountKey != nil {
				owner := meta.OwnerUsername
				if owner == "" {
					// Share list is owner-side: caller owns the file.
					owner = session.Username
				}
				filename, filenameErr := decryptMetadataField(
					meta.EncryptedFilename, meta.FilenameNonce, accountKey,
					share.FileID, crypto.AADFieldFilename, owner,
				)
				sha256sum, shaErr := decryptMetadataField(
					meta.EncryptedSHA256, meta.SHA256Nonce, accountKey,
					share.FileID, crypto.AADFieldSha256, owner,
				)

				if filenameErr == nil {
					item.FilenameLocal = filename
				}
				if shaErr == nil {
					item.SHA256Local = sha256sum
				}
				item.MetadataDecrypted = filenameErr == nil || shaErr == nil
			}
		}

		enriched = append(enriched, item)
	}

	return enriched, nil
}

func collectShareFileIDs(shares []ShareInfo) []string {
	seen := make(map[string]struct{}, len(shares))
	fileIDs := make([]string, 0, len(shares))
	for _, share := range shares {
		if share.FileID == "" {
			continue
		}
		if _, ok := seen[share.FileID]; ok {
			continue
		}
		seen[share.FileID] = struct{}{}
		fileIDs = append(fileIDs, share.FileID)
	}
	sort.Strings(fileIDs)
	return fileIDs
}

func fetchMetadataBatchForShares(client *HTTPClient, session *AuthSession, fileIDs []string) (map[string]ServerFileInfo, error) {
	if len(fileIDs) == 0 {
		return map[string]ServerFileInfo{}, nil
	}

	payload, err := json.Marshal(map[string]interface{}{"file_ids": fileIDs})
	if err != nil {
		return nil, fmt.Errorf("failed to marshal metadata batch request: %w", err)
	}

	req, err := http.NewRequest("POST", client.baseURL+"/api/files/metadata/batch", bytes.NewReader(payload))
	if err != nil {
		return nil, fmt.Errorf("failed to create metadata batch request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+session.AccessToken)
	req.Header.Set("Content-Type", "application/json")

	resp, err := client.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch metadata batch: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("metadata batch returned HTTP %d: %s", resp.StatusCode, string(body))
	}

	var batchResp FileMetadataBatchResponse
	if err := decodeJSONResponse(resp, &batchResp); err != nil {
		return nil, fmt.Errorf("failed to decode metadata batch response: %w", err)
	}

	if batchResp.Files == nil {
		return map[string]ServerFileInfo{}, nil
	}

	return batchResp.Files, nil
}

func defaultString(value, fallback string) string {
	if strings.TrimSpace(value) == "" {
		return fallback
	}
	return value
}

func handleShareRevoke(client *HTTPClient, config *ClientConfig, args []string) error {
	fs := flag.NewFlagSet("share revoke", flag.ExitOnError)
	shareID := fs.String("share-id", "", "Share ID to revoke")

	if err := fs.Parse(args); err != nil {
		return err
	}

	if *shareID == "" {
		return fmt.Errorf("--share-id is required")
	}

	session, err := requireSession(config)
	if err != nil {
		return err
	}

	// POST /api/shares/:id/revoke with reason
	body := bytes.NewBufferString(`{"reason":"manual"}`)
	req, err := http.NewRequest("POST", client.baseURL+"/api/shares/"+*shareID+"/revoke", body)
	if err != nil {
		return fmt.Errorf("failed to create request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+session.AccessToken)
	req.Header.Set("Content-Type", "application/json")

	resp, err := client.client.Do(req)
	if err != nil {
		return fmt.Errorf("failed to revoke share: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		respBody, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("server returned HTTP %d: %s", resp.StatusCode, string(respBody))
	}

	fmt.Printf("Share %s revoked successfully\n", *shareID)
	return nil
}

// shareTicketHolder obtains and caches a short-lived share download ticket,
// refreshing it on demand. It mirrors the browser ShareTicketHolder so both
// clients use the same credential flow against /api/public/shares/:id/ticket.
type shareTicketHolder struct {
	ctx           context.Context
	client        *HTTPClient
	shareID       string
	downloadToken string // base64 static token from the envelope (proof of decryption)
	ticket        string
	expiresAt     time.Time
}

func newShareTicketHolder(ctx context.Context, client *HTTPClient, shareID, downloadTokenB64 string) *shareTicketHolder {
	return &shareTicketHolder{ctx: ctx, client: client, shareID: shareID, downloadToken: downloadTokenB64}
}

// get returns a valid ticket, fetching or refreshing as needed.
func (h *shareTicketHolder) get() (string, error) {
	if h.ticket != "" && time.Now().Before(h.expiresAt) {
		return h.ticket, nil
	}
	return h.refresh()
}

// refresh forces a fresh ticket from the server.
func (h *shareTicketHolder) refresh() (string, error) {
	body, err := json.Marshal(map[string]string{"download_token": h.downloadToken})
	if err != nil {
		return "", fmt.Errorf("failed to marshal ticket request: %w", err)
	}
	ticketURL := h.client.baseURL + "/api/public/shares/" + h.shareID + "/ticket"
	req, err := http.NewRequestWithContext(h.ctx, "POST", ticketURL, bytes.NewReader(body))
	if err != nil {
		return "", fmt.Errorf("failed to create ticket request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := h.client.client.Do(req)
	if err != nil {
		return "", fmt.Errorf("failed to request share ticket: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		respBody, _ := io.ReadAll(resp.Body)
		return "", fmt.Errorf("ticket issuance failed (HTTP %d): %s", resp.StatusCode, sanitizeDisplayText(strings.TrimSpace(string(respBody))))
	}

	var parsed struct {
		Ticket    string `json:"ticket"`
		ExpiresIn int    `json:"expires_in"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		return "", fmt.Errorf("failed to decode ticket response: %w", err)
	}
	if parsed.Ticket == "" {
		return "", fmt.Errorf("ticket response missing ticket field")
	}
	h.ticket = parsed.Ticket
	// Refresh a bit before the server-stated expiry to avoid races.
	lead := 30 * time.Second
	if d := time.Duration(parsed.ExpiresIn) * time.Second; d > lead {
		h.expiresAt = time.Now().Add(d - lead)
	} else {
		h.expiresAt = time.Now().Add(5 * time.Second)
	}
	return h.ticket, nil
}

// setShareAuthHeader sets X-Share-Ticket on the request, refreshing the ticket if needed.
func setShareAuthHeader(req *http.Request, h *shareTicketHolder) error {
	ticket, err := h.get()
	if err != nil {
		return err
	}
	req.Header.Set("X-Share-Ticket", ticket)
	return nil
}

// readChunkBody reads a downloaded encrypted chunk without io.ReadAll's
// power-of-two doubling spike (a 16 MiB + 28 byte GCM chunk otherwise doubles
// from 16 MiB to 32 MiB on every chunk). Reuses buf when it has enough capacity.
func readChunkBody(resp *http.Response, buf []byte) ([]byte, error) {
	const maxChunkBodyBytes = 256*1024*1024 + 1024
	if resp.ContentLength > 0 && resp.ContentLength <= maxChunkBodyBytes {
		size := int(resp.ContentLength)
		if cap(buf) >= size {
			buf = buf[:size]
		} else {
			buf = make([]byte, size)
		}
		if _, err := io.ReadFull(resp.Body, buf); err != nil {
			return nil, err
		}
		var extra [1]byte
		n, err := resp.Body.Read(extra[:])
		if n > 0 {
			return nil, fmt.Errorf("chunk body exceeded declared Content-Length %d", size)
		}
		if err != nil && err != io.EOF {
			return nil, err
		}
		return buf, nil
	}
	return io.ReadAll(io.LimitReader(resp.Body, maxChunkBodyBytes+1))
}

// fetchShareChunkWithTicketRefresh downloads one encrypted share chunk, sending
// the short-lived X-Share-Ticket. On a 403 (ticket expired mid-download) it
// forces a ticket refresh and retries the chunk once, then applies the shared
// transfer retry policy for network / 5xx / 429 failures.
func fetchShareChunkWithTicketRefresh(client *HTTPClient, h *shareTicketHolder, shareID string, chunkIndex, chunkCount int64, reuseBuf []byte) ([]byte, error) {
	chunkURL := fmt.Sprintf("%s/api/public/shares/%s/chunks/%d", client.baseURL, shareID, chunkIndex)

	encChunk := reuseBuf
	err := withTransferRetry(h.ctx, func() error {
		doFetch := func() (*http.Response, error) {
			req, err := http.NewRequestWithContext(h.ctx, "GET", chunkURL, nil)
			if err != nil {
				return nil, fmt.Errorf("failed to create chunk request: %w", err)
			}
			if err := setShareAuthHeader(req, h); err != nil {
				return nil, fmt.Errorf("failed to obtain share ticket: %w", err)
			}
			return client.client.Do(req)
		}

		resp, err := doFetch()
		if err != nil {
			return err
		}
		if resp.StatusCode == http.StatusForbidden {
			resp.Body.Close()
			if _, refreshErr := h.refresh(); refreshErr != nil {
				return fmt.Errorf("chunk %d returned 403 and ticket refresh failed: %w", chunkIndex, refreshErr)
			}
			resp, err = doFetch()
			if err != nil {
				return err
			}
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return &httpStatusError{
				Status: resp.StatusCode,
				Body:   fmt.Sprintf("chunk %d/%d", chunkIndex+1, chunkCount),
			}
		}
		var readErr error
		encChunk, readErr = readChunkBody(resp, encChunk)
		return readErr
	}, func(attempt int, err error, delay time.Duration) {
		logVerbose("  Share chunk %d download retry %d after %s: %v", chunkIndex, attempt, delay, err)
	})
	if err != nil {
		return nil, err
	}
	return encChunk, nil
}

func handleShareDownload(client *HTTPClient, config *ClientConfig, args []string) error {
	fs := flag.NewFlagSet("share download", flag.ExitOnError)
	shareID := fs.String("share-id", "", "Share ID to download")
	outputPath := fs.String("output", "", "Output file path (default: a safe form of the shared filename in the current directory, never replacing an existing entry)")
	passwordStdin := fs.Bool("password-stdin", false, "Read share password from stdin")

	if err := fs.Parse(args); err != nil {
		return err
	}
	defer withPasswordStdin(*passwordStdin)()

	if *shareID == "" {
		return fmt.Errorf("--share-id is required")
	}

	ctx, stop := interruptContext()
	defer stop()

	// Step 1: Fetch share envelope (no auth required -- public endpoint)
	// GET /api/public/shares/:id/envelope -> {share_id, file_id, salt, encrypted_envelope, size_bytes}
	envelopeURL := client.baseURL + "/api/public/shares/" + *shareID + "/envelope"
	envelopeReq, err := http.NewRequestWithContext(ctx, "GET", envelopeURL, nil)
	if err != nil {
		return fmt.Errorf("failed to create envelope request: %w", err)
	}

	envelopeResp, err := client.client.Do(envelopeReq)
	if err != nil {
		return fmt.Errorf("failed to fetch share envelope: %w", err)
	}
	defer envelopeResp.Body.Close()

	if envelopeResp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(envelopeResp.Body)
		return fmt.Errorf("share not found or expired (HTTP %d): %s", envelopeResp.StatusCode, sanitizeDisplayText(strings.TrimSpace(string(body))))
	}

	var shareEnvelopeData struct {
		ShareID           string `json:"share_id"`
		FileID            string `json:"file_id"`
		Salt              string `json:"salt"`
		EncryptedEnvelope string `json:"encrypted_envelope"`
		SizeBytes         int64  `json:"size_bytes"`
	}
	if err := decodeJSONResponse(envelopeResp, &shareEnvelopeData); err != nil {
		return fmt.Errorf("failed to decode share envelope response: %w", err)
	}

	if shareEnvelopeData.Salt == "" {
		return fmt.Errorf("share envelope missing salt")
	}
	if shareEnvelopeData.EncryptedEnvelope == "" {
		return fmt.Errorf("share envelope missing encrypted_envelope")
	}
	if shareEnvelopeData.FileID == "" {
		return fmt.Errorf("share envelope missing file_id")
	}
	// The envelope AAD must bind to the share the user asked for, not to an ID
	// the server chooses to echo back.
	if shareEnvelopeData.ShareID != *shareID {
		return fmt.Errorf("server returned an envelope for a different share; refusing to continue")
	}

	// Step 2: Prompt for share password and derive share KEK
	sharePass, err := readPassword("Enter share password: ")
	if err != nil {
		return fmt.Errorf("failed to read share password: %w", err)
	}
	defer clearBytes(sharePass)

	shareKEK, err := crypto.DeriveShareKey(string(sharePass), shareEnvelopeData.Salt)
	if err != nil {
		return fmt.Errorf("failed to derive share KEK: %w", err)
	}
	defer clearBytes(shareKEK)

	// Step 3: Decrypt the share envelope with AES-GCM-AAD
	// AAD = shareID + fileID (binds envelope to this specific share)
	encryptedEnvelope, err := decodeBase64(shareEnvelopeData.EncryptedEnvelope)
	if err != nil {
		return fmt.Errorf("failed to decode encrypted envelope: %w", err)
	}

	aad := crypto.CreateAAD(*shareID, shareEnvelopeData.FileID)
	envelopeJSON, err := crypto.DecryptGCMWithAAD(encryptedEnvelope, shareKEK, aad)
	if err != nil {
		return fmt.Errorf("failed to decrypt share envelope (wrong password?): %w", err)
	}

	// Step 4: Parse the share envelope JSON to get FEK, download token, filename, sha256
	envelope, err := crypto.ParseShareEnvelope(envelopeJSON)
	if err != nil {
		return fmt.Errorf("failed to parse share envelope: %w", err)
	}

	// The sharer authors every envelope field, so the filename and digest are
	// untrusted input.
	if envelope.SHA256 != "" && !isLowerHexSHA256(envelope.SHA256) {
		return fmt.Errorf("share envelope contains a malformed SHA-256 digest; refusing to download")
	}
	target := exactOutputTarget(*outputPath)
	if *outputPath == "" {
		resolved, resolveErr := resolveDefaultDownloadPath(".", envelope.Filename, *shareID+".bin")
		if resolveErr != nil {
			return resolveErr
		}
		target = resolved
	}

	// Decode FEK and download token from envelope
	fek, err := decodeBase64(envelope.FEK)
	if err != nil {
		return fmt.Errorf("failed to decode FEK from envelope: %w", err)
	}
	defer clearBytes(fek)

	downloadToken, err := decodeBase64(envelope.DownloadToken)
	if err != nil {
		return fmt.Errorf("failed to decode download token from envelope: %w", err)
	}
	downloadTokenB64 := encodeBase64(downloadToken)

	// Exchange the static download token (proof of envelope decryption) for a
	// short-lived, entity-bound download ticket. The ticket is presented as
	// X-Share-Ticket on chunk fetches and refreshed on 403, replacing the
	// never-rotated static token as the per-chunk credential. Mirrors the
	// browser share-access flow.
	ticketHolder := newShareTicketHolder(ctx, client, *shareID, downloadTokenB64)

	// Step 5: Get chunk metadata
	// GET /api/public/shares/:id/metadata -> {file_id, size_bytes, chunk_count, chunk_size_bytes}
	chunkMetaURL := client.baseURL + "/api/public/shares/" + *shareID + "/metadata"
	chunkMetaReq, err := http.NewRequestWithContext(ctx, "GET", chunkMetaURL, nil)
	if err != nil {
		return fmt.Errorf("failed to create chunk metadata request: %w", err)
	}
	if err := setShareAuthHeader(chunkMetaReq, ticketHolder); err != nil {
		return fmt.Errorf("failed to obtain share ticket: %w", err)
	}

	chunkMetaResp, err := client.client.Do(chunkMetaReq)
	if err != nil {
		return fmt.Errorf("failed to fetch chunk metadata: %w", err)
	}
	defer chunkMetaResp.Body.Close()

	if chunkMetaResp.StatusCode != http.StatusOK {
		return fmt.Errorf("failed to get chunk metadata (HTTP %d)", chunkMetaResp.StatusCode)
	}

	var chunkMeta struct {
		FileID         string `json:"file_id"`
		SizeBytes      int64  `json:"size_bytes"`
		ChunkCount     int64  `json:"chunk_count"`
		ChunkSizeBytes int64  `json:"chunk_size_bytes"`
	}
	if err := decodeJSONResponse(chunkMetaResp, &chunkMeta); err != nil {
		return fmt.Errorf("failed to decode chunk metadata: %w", err)
	}
	if chunkMeta.FileID != shareEnvelopeData.FileID {
		return fmt.Errorf("share metadata file_id does not match the share envelope; refusing to continue")
	}

	chunkCount := chunkMeta.ChunkCount
	if chunkCount == 0 {
		chunkCount = 1
	}

	sizeBytes := shareEnvelopeData.SizeBytes
	if sizeBytes == 0 {
		sizeBytes = chunkMeta.SizeBytes
	}

	fmt.Printf("Downloading shared file...\n")
	if envelope.Filename != "" {
		fmt.Printf("  Filename: %s\n", sanitizeDisplayText(envelope.Filename))
	}
	fmt.Printf("  Size: %s\n", formatFileSize(sizeBytes))
	fmt.Printf("  Chunks: %d\n", chunkCount)

	var verifiedSHA256 string
	savedPath, err := target.write(func(outFile *os.File) error {
		var encChunkBuf []byte
		defer func() { clearBytes(encChunkBuf) }()
		for i := int64(0); i < chunkCount; i++ {
			if err := ctx.Err(); err != nil {
				return fmt.Errorf("share download interrupted: %w", err)
			}
			encChunk, err := fetchShareChunkWithTicketRefresh(client, ticketHolder, *shareID, i, chunkCount, encChunkBuf)
			if err != nil {
				return err
			}
			encChunkBuf = encChunk

			// Anonymous share recipient chunk AAD uses the underlying file ID.
			plaintext, err := decryptChunk(encChunk, fek, chunkMeta.FileID, i, chunkCount)
			clearBytes(encChunk)
			if err != nil {
				return fmt.Errorf("failed to decrypt chunk %d: %w", i, err)
			}
			if _, err := outFile.Write(plaintext); err != nil {
				clearBytes(plaintext)
				return fmt.Errorf("failed to write chunk %d: %w", i, err)
			}
			clearBytes(plaintext)
			if verbose {
				progress := float64(i+1) / float64(chunkCount) * 100
				logVerbose("  Chunk %d/%d (%.1f%%)", i+1, chunkCount, progress)
			}
		}
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("share download interrupted: %w", err)
		}
		if envelope.SHA256 == "" {
			return nil
		}
		actualSHA256, err := computeStreamingSHA256(outFile.Name())
		if err != nil {
			return fmt.Errorf("failed to compute SHA-256 of completed shared output: %w", err)
		}
		if actualSHA256 != envelope.SHA256 {
			return fmt.Errorf("[FAIL] SHA-256 mismatch!\n  Expected: %s\n  Got:      %s\n  File may be corrupt or tampered", envelope.SHA256, actualSHA256)
		}
		verifiedSHA256 = actualSHA256
		return nil
	})
	if err != nil {
		return fmt.Errorf("share download failed: %w", err)
	}

	fmt.Printf("Download complete!\n")
	fmt.Printf("  Saved to: %s\n", sanitizeDisplayText(savedPath))
	fmt.Printf("  Size: %s\n", formatFileSize(sizeBytes))
	if verifiedSHA256 != "" {
		fmt.Printf("  [OK] SHA-256 verified: %s\n", verifiedSHA256)
	}

	return nil
}

// ============================================================
// GENERATE TEST FILE COMMAND
// ============================================================

func handleGenerateTOTPCommand(args []string) error {
	fs := flag.NewFlagSet("generate-totp", flag.ExitOnError)
	secret := fs.String("secret", "", "Base32 TOTP secret")
	fs.Usage = func() {
		fmt.Printf("Usage: arkfile-client generate-totp --secret SECRET\n\nGenerate a current TOTP code from a base32 secret.\n")
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *secret == "" {
		return fmt.Errorf("--secret is required")
	}
	code, err := generateTOTPCode(*secret)
	if err != nil {
		return err
	}
	fmt.Println(code)
	return nil
}

func handleGenerateTestFileCommand(args []string) error {
	fs := flag.NewFlagSet("generate-test-file", flag.ExitOnError)
	filename := fs.String("filename", "test.bin", "Output filename")
	sizeMB := fs.Int("size-mb", 10, "File size in MB (alternative to --size)")
	sizeBytes := fs.Int64("size", 0, "Exact file size in bytes (overrides --size-mb)")
	pattern := fs.String("pattern", "random", "Data pattern: random, zeros, sequential")

	if err := fs.Parse(args); err != nil {
		return err
	}

	var totalBytes int64
	if *sizeBytes > 0 {
		totalBytes = *sizeBytes
	} else {
		totalBytes = int64(*sizeMB) * 1024 * 1024
	}

	if totalBytes <= 0 {
		return fmt.Errorf("file size must be positive")
	}

	logVerbose("Generating %s test file (%s, %s pattern)...", *filename, formatFileSize(totalBytes), *pattern)

	f, err := os.OpenFile(*filename, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0644)
	if err != nil {
		return fmt.Errorf("failed to create file: %w", err)
	}
	defer f.Close()

	const bufSize = 1024 * 1024 // 1MB write buffer
	buf := make([]byte, bufSize)
	remaining := totalBytes

	for remaining > 0 {
		toWrite := int64(bufSize)
		if remaining < toWrite {
			toWrite = remaining
		}
		chunk := buf[:toWrite]

		switch *pattern {
		case "zeros":
			for i := range chunk {
				chunk[i] = 0
			}
		case "sequential":
			for i := range chunk {
				chunk[i] = byte(i % 256)
			}
		default: // random
			if _, err := rand.Read(chunk); err != nil {
				return fmt.Errorf("failed to generate random data: %w", err)
			}
		}

		if _, err := f.Write(chunk); err != nil {
			return fmt.Errorf("failed to write data: %w", err)
		}

		remaining -= toWrite
	}

	fmt.Printf("Test file generated!\n")
	fmt.Printf("  Path: %s\n", *filename)
	fmt.Printf("  Size: %s (%d bytes)\n", formatFileSize(totalBytes), totalBytes)
	fmt.Printf("  Pattern: %s\n", *pattern)

	return nil
}

// ============================================================
// CONTACT INFO COMMAND
// ============================================================

// ContactInfoResponse represents the API response for contact info endpoints
type ContactInfoResponse struct {
	DisplayName string          `json:"display_name"`
	Contacts    []ContactMethod `json:"contacts"`
	Notes       string          `json:"notes"`
}

// ContactMethod represents a single contact method
type ContactMethod struct {
	Type  string `json:"type,omitempty"`
	Value string `json:"value,omitempty"`
	Label string `json:"label,omitempty"`
}

func handleContactInfoCommand(client *HTTPClient, config *ClientConfig, args []string) error {
	if len(args) < 1 {
		fmt.Println("Usage: arkfile-client contact-info <subcommand>")
		fmt.Println()
		fmt.Println("Subcommands:")
		fmt.Println("  get       View your contact information")
		fmt.Println("  set       Set your contact information (interactive or --json)")
		fmt.Println("  delete    Delete your contact information")
		return nil
	}

	switch args[0] {
	case "get":
		return handleContactInfoGet(client, config)
	case "set":
		return handleContactInfoSet(client, config, args[1:])
	case "delete":
		return handleContactInfoDelete(client, config)
	default:
		return fmt.Errorf("unknown subcommand: %s (use: get, set, delete)", args[0])
	}
}

func handleContactInfoGet(client *HTTPClient, config *ClientConfig) error {
	session, err := requireSession(config)
	if err != nil {
		return err
	}

	resp, err := client.makeRequest("GET", "/api/user/contact-info", nil, session.AccessToken)
	if err != nil {
		return fmt.Errorf("failed to get contact info: %w", err)
	}

	hasInfo, _ := resp.Data["has_contact_info"].(bool)
	if !hasInfo {
		fmt.Println("No contact information set.")
		fmt.Println("Use 'arkfile-client contact-info set' to add your contact details.")
		return nil
	}

	// Extract contact_info from response data
	contactInfoRaw, ok := resp.Data["contact_info"]
	if !ok {
		return fmt.Errorf("invalid response: missing contact_info")
	}

	// Re-marshal and unmarshal to get typed struct
	infoJSON, err := json.Marshal(contactInfoRaw)
	if err != nil {
		return fmt.Errorf("failed to parse contact info: %w", err)
	}

	var info ContactInfoResponse
	if err := json.Unmarshal(infoJSON, &info); err != nil {
		return fmt.Errorf("failed to parse contact info: %w", err)
	}

	fmt.Printf("Contact Information for %s\n", session.Username)
	fmt.Printf("  Display Name: %s\n", info.DisplayName)

	if len(info.Contacts) > 0 {
		fmt.Println("  Contacts:")
		for i, c := range info.Contacts {
			label := c.Type
			if c.Type == "other" && c.Label != "" {
				label = c.Label
			}
			fmt.Printf("    [%d] %s: %s\n", i+1, label, c.Value)
		}
	} else {
		fmt.Println("  Contacts: (none)")
	}

	if info.Notes != "" {
		fmt.Printf("  Notes: %s\n", info.Notes)
	}

	return nil
}

func handleContactInfoSet(client *HTTPClient, config *ClientConfig, args []string) error {
	session, err := requireSession(config)
	if err != nil {
		return err
	}

	fs := flag.NewFlagSet("contact-info set", flag.ExitOnError)
	jsonFile := fs.String("json", "", "JSON file path (use - for stdin)")

	if err := fs.Parse(args); err != nil {
		return err
	}

	var info ContactInfoResponse

	if *jsonFile != "" {
		// Load from JSON file or stdin
		var data []byte
		if *jsonFile == "-" {
			data, err = io.ReadAll(os.Stdin)
		} else {
			data, err = os.ReadFile(*jsonFile)
		}
		if err != nil {
			return fmt.Errorf("failed to read JSON: %w", err)
		}
		if err := json.Unmarshal(data, &info); err != nil {
			return fmt.Errorf("invalid JSON: %w", err)
		}
	} else {
		// Interactive mode
		reader := bufio.NewReader(os.Stdin)

		fmt.Printf("Display name (default: %s): ", session.Username)
		name, _ := reader.ReadString('\n')
		info.DisplayName = strings.TrimSpace(name)
		if info.DisplayName == "" {
			info.DisplayName = session.Username
		}

		// Collect contact methods
		for {
			fmt.Print("Add contact method? (y/n): ")
			answer, _ := reader.ReadString('\n')
			answer = strings.TrimSpace(strings.ToLower(answer))
			if answer != "y" && answer != "yes" {
				break
			}

			fmt.Print("  Type (email/sms/signal/whatsapp/wechat/telegram/matrix/other): ")
			cType, _ := reader.ReadString('\n')
			cType = strings.TrimSpace(strings.ToLower(cType))

			contact := ContactMethod{Type: cType}

			if cType == "other" {
				fmt.Print("  Label (e.g. Session, Threema): ")
				label, _ := reader.ReadString('\n')
				contact.Label = strings.TrimSpace(label)
			}

			fmt.Print("  Value: ")
			value, _ := reader.ReadString('\n')
			contact.Value = strings.TrimSpace(value)

			if contact.Value == "" {
				fmt.Println("  Skipped (no value provided)")
				continue
			}

			info.Contacts = append(info.Contacts, contact)
		}

		fmt.Print("Notes for admin (optional, press Enter to skip): ")
		notes, _ := reader.ReadString('\n')
		info.Notes = strings.TrimSpace(notes)
	}

	if info.DisplayName == "" {
		info.DisplayName = session.Username
	}
	if len(info.Contacts) == 0 && info.Notes == "" && info.DisplayName == session.Username {
		return fmt.Errorf("add a contact method, notes, or a custom display name before saving")
	}

	// Send to server
	_, err = client.makeRequest("PUT", "/api/user/contact-info", info, session.AccessToken)
	if err != nil {
		return fmt.Errorf("failed to save contact info: %w", err)
	}

	fmt.Println("Contact information saved successfully.")
	return nil
}

// ============================================================
// DELETE FILE COMMAND
// ============================================================

func handleDeleteFileCommand(client *HTTPClient, config *ClientConfig, args []string) error {
	fs := flag.NewFlagSet("delete-file", flag.ExitOnError)
	fileID := fs.String("file-id", "", "File ID to delete")
	confirm := fs.Bool("confirm", false, "Skip confirmation prompt")

	fs.Usage = func() {
		fmt.Printf("Usage: arkfile-client delete-file --file-id FILE_ID [--confirm]\n\nPermanently delete a file from the server.\n")
	}

	if err := fs.Parse(args); err != nil {
		return err
	}

	if *fileID == "" {
		return fmt.Errorf("--file-id is required")
	}

	session, err := requireSession(config)
	if err != nil {
		return err
	}

	if !*confirm {
		fmt.Println("WARNING: This will permanently delete the file from the server.")
		fmt.Println("Consider using 'export' first to save an offline-decryptable backup (.arkbackup)")
		fmt.Println("before deleting, if this file is important.")
		fmt.Printf("\nDelete file %s? Type YES to confirm: ", *fileID)
		reader := bufio.NewReader(os.Stdin)
		answer, err := reader.ReadString('\n')
		if err != nil {
			return fmt.Errorf("failed to read confirmation: %w", err)
		}
		if strings.TrimSpace(answer) != "YES" {
			fmt.Println("Cancelled.")
			return nil
		}
	}

	_, err = client.makeRequest("DELETE", "/api/files/"+*fileID, nil, session.AccessToken)
	if err != nil {
		return fmt.Errorf("failed to delete file: %w", err)
	}

	// Clear digest from agent cache
	agentClient, agentErr := NewAgentClient()
	if agentErr == nil {
		if rmErr := agentClient.RemoveDigest(*fileID, session.AccessToken); rmErr != nil {
			logVerbose("Warning: failed to remove digest from cache: %v", rmErr)
		}
	}

	fmt.Printf("File %s deleted successfully.\n", *fileID)
	return nil
}

func handleContactInfoDelete(client *HTTPClient, config *ClientConfig) error {
	session, err := requireSession(config)
	if err != nil {
		return err
	}

	_, err = client.makeRequest("DELETE", "/api/user/contact-info", nil, session.AccessToken)
	if err != nil {
		return fmt.Errorf("failed to delete contact info: %w", err)
	}

	fmt.Println("Contact information deleted.")
	return nil
}

// ============================================================
// REVOKE ALL COMMAND
// ============================================================

// handleRevokeAllCommand calls POST /api/auth/revoke-all, which immediately
// revokes all refresh tokens AND invalidates all active JWTs for the current
// user by writing a user_jwt_revocations row. Use this when a session may be
// compromised or to force all devices to log out simultaneously.
func handleRevokeAllCommand(config *ClientConfig, args []string) error {
	session, err := requireSession(config)
	if err != nil {
		return fmt.Errorf("not logged in: %w", err)
	}

	client := newHTTPClient(config.ServerURL, config.TLSInsecure, config.TimeoutSecs, verbose)

	_, err = client.makeRequest("POST", "/api/auth/revoke-all", nil, session.AccessToken)
	if err != nil {
		return fmt.Errorf("revoke-all request failed: %w", err)
	}

	// Clear local session file and agent key cache.
	agentClient, agentErr := NewAgentClient()
	if agentErr == nil {
		if clearErr := agentClient.Clear(); clearErr != nil {
			logVerbose("Warning: failed to clear agent: %v", clearErr)
		}
	}

	if removeErr := os.Remove(config.TokenFile); removeErr != nil && !os.IsNotExist(removeErr) {
		logVerbose("Warning: failed to remove session file: %v", removeErr)
	}

	fmt.Println("All sessions revoked. You are now logged out of all devices.")
	return nil
}
