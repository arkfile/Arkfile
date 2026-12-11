package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/arkfile/Arkfile/config"
	"github.com/arkfile/Arkfile/sysbackup"
	"github.com/arkfile/Arkfile/sysbackup/sqlitecheck"
)

func handleBackupCommand(_ *HTTPClient, _ *AdminConfig, args []string) error {
	if len(args) == 0 {
		printBackupUsage()
		return nil
	}

	switch args[0] {
	case "init":
		return handleBackupInit(args[1:])
	case "status":
		return handleBackupStatus(args[1:])
	case "list":
		return handleBackupList(args[1:])
	case "run":
		return handleBackupRun(args[1:])
	case "decrypt":
		return handleBackupDecrypt(args[1:])
	case "verify":
		return handleBackupVerify(args[1:])
	case "inspect":
		return handleBackupInspect(args[1:])
	case "restore":
		return handleBackupRestore(args[1:])
	case "help", "--help", "-h":
		printBackupUsage()
		return nil
	default:
		return fmt.Errorf("unknown backup subcommand %q (expected init, status, list, run, decrypt, verify, inspect, or restore)", args[0])
	}
}

func printBackupUsage() {
	fmt.Print(`Usage: arkfile-admin backup <subcommand> [FLAGS]

Manage encrypted server-local system backups (rqlite snapshot + secrets/keys)
and disaster-recovery host restoration.

SUBCOMMANDS:
    init       On-host convenience ceremony to generate /etc/arkfile-backup/recipient.json
               (Production VPS operators should prefer offline 'arkfile-backup-key keygen')
    status     Display backup recipient fingerprint, schedule, disk space, and last run status
    list       List encrypted .arksysbackup archives stored in /var/backups/arkfile
    run        Create a verified, hybrid-encrypted .arksysbackup snapshot and prune old copies
    verify     Decrypt and verify a .arksysbackup archive without writing plaintext to disk
    decrypt    Decrypt and extract a .arksysbackup archive to a directory
    inspect    Show public header metadata of a .arksysbackup archive (no passphrase required)
    restore    Restore rqlite database and server secrets/keys from a verified backup bundle

EXAMPLES:
    # On-host init (prompts interactively on the terminal with echo disabled):
    sudo arkfile-admin backup init

    # On-host init using physical five-dice rolls:
    sudo arkfile-admin backup init --dice

    # Check backup status and visually confirm the recipient short fingerprint:
    sudo arkfile-admin backup status

    # Trigger an immediate encrypted backup (for example before running prod-update.sh):
    sudo arkfile-admin backup run

    # Dry-run then apply a disaster-recovery restore from a decrypted bundle in /run:
    sudo arkfile-admin backup restore --from /run/arkfile-restore --dry-run
    sudo arkfile-admin backup restore --from /run/arkfile-restore --confirm
`)
}

func handleBackupInit(args []string) error {
	fs := flag.NewFlagSet("backup init", flag.ExitOnError)
	recipientFile := fs.String("recipient-file", sysbackup.DefaultRecipientPath, "Output path for public recipient.json")
	dice := fs.Bool("dice", false, "Roll physical six-sided dice using the embedded EFF Large Wordlist")
	words := fs.Int("words", sysbackup.MinDicewareWordCount, "Number of diceware words when --dice is set (12..20)")
	diceRolls := fs.String("dice-rolls", "", "Comma-separated 5-digit dice rolls (non-interactive automation/testing only)")
	passwordStdin := fs.Bool("password-stdin", false, "Read backup passphrase from stdin (automation/testing only)")
	allowCustom := fs.Bool("allow-custom-wordlist", false, "Accept 12+ alphabetic words (at least 8 distinct) from a non-EFF diceware wordlist")
	force := fs.Bool("force", false, "Overwrite existing recipient.json")
	argonMemKiB := fs.Uint("kdf-memory-kib", uint(sysbackup.DefaultArgonMemoryKiB), "Argon2id memory parameter in KiB")
	argonTime := fs.Uint("kdf-time", uint(sysbackup.DefaultArgonTime), "Argon2id iteration count")
	argonThreads := fs.Uint("kdf-parallelism", uint(sysbackup.DefaultArgonParallelism), "Argon2id parallelism")

	fs.Usage = func() {
		w := fs.Output()
		fmt.Fprint(w, `Usage: sudo arkfile-admin backup init [FLAGS]

On-host convenience ceremony to derive a hybrid ML-KEM-1024 + ECDH P-384 public key
and write /etc/arkfile-backup/recipient.json (0600 root:root). For production VPS
deployments, running 'arkfile-backup-key keygen' offline on an airgapped/Tails machine
is recommended so the backup passphrase never enters server RAM or SSH sessions.

PASSPHRASE INPUT MODES:
    Default (no input flags):
        Prompts interactively on the controlling terminal (/dev/tty) with echo disabled
        so nothing is displayed on screen or recorded in shell history, then prompts once
        more to verify recovery before writing recipient.json. Accepts either:
          - 12+ words from the EFF Large Wordlist (at least 8 distinct), or
          - a 32+ character random password with uppercase, lowercase, digits, and symbols.
    --dice:
        Interactive physical dice-roll mode. Prompts for 12 rolls of 5 six-sided dice
        (digits 1-6; up to 20 words via --words), displays the mapped EFF Large Wordlist
        passphrase to record offline, then prompts with echo disabled to verify your written copy.
    --password-stdin / --dice-rolls:
        Non-interactive pipe/flag input strictly for automated scripts and tests.

FLAGS:
`)
		fs.PrintDefaults()
		fmt.Fprint(w, `
EXAMPLES:
    sudo arkfile-admin backup init
    sudo arkfile-admin backup init --dice
`)
	}

	if err := fs.Parse(args); err != nil {
		return err
	}

	fmt.Println("Note: Running 'backup init' derives the keypair on this host using mlock/MADV_DONTDUMP")
	fmt.Println("and zeroes buffers before exiting. For production VPS deployments, running")
	fmt.Println("'arkfile-backup-key keygen' offline on an airgapped/Tails system is stronger")
	fmt.Println("because the backup passphrase never enters server RAM or SSH sessions.")
	fmt.Println()

	cfg, err := sysbackup.RunKeygenCeremony(sysbackup.KeygenCeremonyOptions{
		OutputPath:          *recipientFile,
		FileMode:            0600,
		ForceOverwrite:      *force,
		DiceMode:            *dice,
		DiceWordCount:       *words,
		DiceRollsCSV:        *diceRolls,
		PasswordStdin:       *passwordStdin,
		AllowCustomWordlist: *allowCustom,
		KDF: sysbackup.KDFParams{
			MemoryKiB:   uint32(*argonMemKiB),
			TimeCost:    uint32(*argonTime),
			Parallelism: uint8(*argonThreads),
		},
		Out: os.Stdout,
	})
	if err != nil {
		return err
	}

	if os.Geteuid() == 0 {
		_ = os.Chown(filepath.Dir(*recipientFile), 0, 0)
		_ = os.Chown(*recipientFile, 0, 0)
	}

	fmt.Println()
	fmt.Printf("[OK] Public recipient installed at %s\n", *recipientFile)
	fmt.Printf("     Short fingerprint: %s\n", cfg.ShortFingerprint)
	fmt.Println("     Enable weekly automated backups with: sudo systemctl enable --now arkfile-backup.timer")
	fmt.Println("     Run an immediate backup now with:     sudo arkfile-admin backup run")
	return nil
}

func handleBackupStatus(args []string) error {
	fs := flag.NewFlagSet("backup status", flag.ExitOnError)
	recipientFile := fs.String("recipient-file", sysbackup.DefaultRecipientPath, "Path to recipient.json")
	backupEnv := fs.String("backup-env", sysbackup.DefaultBackupEnvPath, "Path to backup.env")
	backupDirFlag := fs.String("backup-dir", "", "Override BACKUP_DIR")
	stateFile := fs.String("state-file", sysbackup.DefaultStateFilePath, "Path to state.json")
	jsonOut := fs.Bool("json", false, "Output as JSON")

	if err := fs.Parse(args); err != nil {
		return err
	}

	settings, err := sysbackup.LoadLocalBackupSettings(*backupEnv)
	if err != nil {
		return err
	}
	if *backupDirFlag != "" {
		settings.BackupDir = *backupDirFlag
	}

	configured := false
	var recipient *sysbackup.RecipientConfig
	var recipientErr string
	if rc, rerr := sysbackup.LoadRecipientFile(*recipientFile); rerr == nil {
		configured = true
		recipient = rc
	} else if !errors.Is(rerr, os.ErrNotExist) {
		recipientErr = rerr.Error()
	}

	runState, _ := sysbackup.LoadBackupRunState(*stateFile)
	archives, _ := sysbackup.ListLocalArchives(settings.BackupDir)

	var availBytes, totalBytes uint64
	if sp, serr := sysbackup.StatfsFunc(existingDirOrParent(settings.BackupDir)); serr == nil {
		availBytes = sp.AvailableBytes
		totalBytes = sp.TotalBytes
	}

	timerEnabled, timerActive := querySystemdTimerState("arkfile-backup.timer")

	if *jsonOut {
		payload := map[string]interface{}{
			"configured":       configured,
			"recipient_file":   *recipientFile,
			"backup_dir":       settings.BackupDir,
			"keep_count":       settings.KeepCount,
			"min_free_mb":      settings.MinFreeMB,
			"min_free_percent": settings.MinFreePercent,
			"timer_enabled":    timerEnabled,
			"timer_active":     timerActive,
			"archive_count":    len(archives),
			"available_bytes":  availBytes,
			"total_bytes":      totalBytes,
			"last_run":         runState,
		}
		if recipient != nil {
			payload["short_fingerprint"] = recipient.ShortFingerprint
			payload["fingerprint_sha256"] = recipient.FingerprintHex
			payload["suite"] = recipient.Suite
			payload["kdf"] = recipient.KDF
		}
		if recipientErr != "" {
			payload["recipient_error"] = recipientErr
		}
		if len(archives) > 0 {
			payload["latest_archive"] = archives[0]
		}
		return printJSON(payload)
	}

	fmt.Println("Arkfile System Backup Status")
	fmt.Println()
	if configured && recipient != nil {
		fmt.Printf("  Recipient:          configured (%s)\n", *recipientFile)
		fmt.Printf("  Short fingerprint:  %s\n", recipient.ShortFingerprint)
		fmt.Printf("  Recipient SHA-256:  %s\n", recipient.FingerprintHex)
		fmt.Printf("  Cipher suite:       %s\n", recipient.Suite)
		fmt.Printf("  KDF Argon2id:       m=%d KiB, t=%d, p=%d\n", recipient.KDF.MemoryKiB, recipient.KDF.TimeCost, recipient.KDF.Parallelism)
	} else if recipientErr != "" {
		fmt.Printf("  Recipient:          INVALID (%s)\n", recipientErr)
	} else {
		fmt.Printf("  Recipient:          not configured (%s missing)\n", *recipientFile)
	}
	fmt.Printf("  Backup directory:   %s (keep newest %d)\n", settings.BackupDir, settings.KeepCount)
	if totalBytes > 0 {
		fmt.Printf("  Disk available:     %s free of %s (min reserve: %d MiB / %d%%)\n",
			formatFileSize(int64(availBytes)), formatFileSize(int64(totalBytes)), settings.MinFreeMB, settings.MinFreePercent)
	}
	fmt.Printf("  Weekly timer:       enabled=%s, active=%s\n", timerEnabled, timerActive)
	fmt.Printf("  Stored archives:    %d\n", len(archives))
	if len(archives) > 0 {
		fmt.Printf("  Latest archive:     %s (%s)\n", archives[0].Filename, formatFileSize(archives[0].SizeBytes))
	}
	if runState.LastAttemptUTC != "" {
		fmt.Printf("  Last run attempt:   %s (status: %s)\n", runState.LastAttemptUTC, runState.LastStatus)
		if runState.LastError != "" {
			fmt.Printf("  Last error:         %s\n", runState.LastError)
		}
	}
	return nil
}

func existingDirOrParent(p string) string {
	curr := filepath.Clean(p)
	for {
		if info, err := os.Stat(curr); err == nil && info.IsDir() {
			return curr
		}
		parent := filepath.Dir(curr)
		if parent == curr {
			return "/"
		}
		curr = parent
	}
}

func querySystemdTimerState(unit string) (string, string) {
	if _, err := exec.LookPath("systemctl"); err != nil {
		return "n/a", "n/a"
	}
	enabledOut, _ := exec.Command("systemctl", "is-enabled", unit).Output()
	activeOut, _ := exec.Command("systemctl", "is-active", unit).Output()
	en := strings.TrimSpace(string(enabledOut))
	ac := strings.TrimSpace(string(activeOut))
	if en == "" {
		en = "disabled"
	}
	if ac == "" {
		ac = "inactive"
	}
	return en, ac
}

func handleBackupList(args []string) error {
	fs := flag.NewFlagSet("backup list", flag.ExitOnError)
	backupEnv := fs.String("backup-env", sysbackup.DefaultBackupEnvPath, "Path to backup.env")
	backupDirFlag := fs.String("backup-dir", "", "Override BACKUP_DIR")
	jsonOut := fs.Bool("json", false, "Output as JSON")

	if err := fs.Parse(args); err != nil {
		return err
	}

	settings, err := sysbackup.LoadLocalBackupSettings(*backupEnv)
	if err != nil {
		return err
	}
	if *backupDirFlag != "" {
		settings.BackupDir = *backupDirFlag
	}

	archives, err := sysbackup.ListLocalArchives(settings.BackupDir)
	if err != nil {
		return err
	}

	if *jsonOut {
		return printJSON(map[string]interface{}{
			"backup_dir": settings.BackupDir,
			"archives":   archives,
		})
	}

	if len(archives) == 0 {
		fmt.Printf("No backup archives found in %s\n", settings.BackupDir)
		return nil
	}

	fmt.Printf("Encrypted backups in %s (%d):\n", settings.BackupDir, len(archives))
	for _, a := range archives {
		sidecar := "missing"
		if a.HasSidecar {
			sidecar = "present"
		}
		fmt.Printf("  %-64s  %10s  sha256=%s\n", a.Filename, formatFileSize(a.SizeBytes), sidecar)
	}
	return nil
}

func handleBackupRun(args []string) error {
	fs := flag.NewFlagSet("backup run", flag.ExitOnError)
	baseDir := fs.String("base-dir", "/opt/arkfile", "Arkfile installation directory")
	backupConfigDir := fs.String("backup-config-dir", sysbackup.DefaultBackupConfigDir, "Backup config directory")
	recipientFile := fs.String("recipient-file", "", "Path to recipient.json (default: <backup-config-dir>/recipient.json)")
	backupEnv := fs.String("backup-env", "", "Path to backup.env (default: <backup-config-dir>/backup.env)")
	backupDirFlag := fs.String("backup-dir", "", "Override destination BACKUP_DIR")
	keepCountFlag := fs.Int("keep-count", 0, "Override BACKUP_KEEP_COUNT")
	stagingBase := fs.String("staging-dir", sysbackup.DefaultStagingBaseDir, "Tmpfs staging base directory")
	stateFile := fs.String("state-file", sysbackup.DefaultStateFilePath, "Path to state.json")
	caddyEnvPath := fs.String("caddy-env-path", "/var/lib/caddy/caddy-env", "Path to Caddy env file")
	caddyfilePath := fs.String("caddyfile-path", "/etc/caddy/Caddyfile", "Path to Caddyfile")
	rqliteURL := fs.String("rqlite-url", "", "Override rqlite HTTP URL (tests only)")
	jsonOut := fs.Bool("json", false, "Emit JSON result on stdout")

	if err := fs.Parse(args); err != nil {
		return err
	}

	recPath := *recipientFile
	if recPath == "" {
		recPath = filepath.Join(*backupConfigDir, "recipient.json")
	}
	envPath := *backupEnv
	if envPath == "" {
		envPath = filepath.Join(*backupConfigDir, "backup.env")
	}

	attemptTime := time.Now().UTC()
	prevState, _ := sysbackup.LoadBackupRunState(*stateFile)
	recordFailure := func(runErr error) error {
		prevState.LastAttemptUTC = attemptTime.Format(time.RFC3339)
		prevState.LastStatus = "failed"
		prevState.LastError = runErr.Error()
		_ = sysbackup.SaveBackupRunState(*stateFile, prevState)
		return runErr
	}

	recipient, err := sysbackup.LoadRecipientFile(recPath)
	if err != nil {
		return recordFailure(err)
	}

	settings, err := sysbackup.LoadLocalBackupSettings(envPath)
	if err != nil {
		return recordFailure(err)
	}
	if *backupDirFlag != "" {
		settings.BackupDir = *backupDirFlag
	}
	if *keepCountFlag > 0 {
		settings.KeepCount = *keepCountFlag
	}

	if err := os.MkdirAll(*stagingBase, 0700); err != nil {
		return recordFailure(fmt.Errorf("failed creating staging base directory %s: %w", *stagingBase, err))
	}
	runStageDir, err := os.MkdirTemp(*stagingBase, "run-*")
	if err != nil {
		return recordFailure(fmt.Errorf("failed creating per-run staging directory: %w", err))
	}
	_ = os.Chmod(runStageDir, 0700)
	defer os.RemoveAll(runStageDir)

	if err := os.MkdirAll(settings.BackupDir, 0750); err != nil {
		return recordFailure(fmt.Errorf("failed creating backup directory %s: %w", settings.BackupDir, err))
	}

	estimatedBytes := sysbackup.EstimateSnapshotBytes(
		filepath.Join(*baseDir, "var", "lib", "database"),
		filepath.Join(*baseDir, "etc"),
	)
	if err := sysbackup.PreflightDiskSpace(runStageDir, settings.BackupDir, estimatedBytes, settings.MinFreeMB, settings.MinFreePercent); err != nil {
		return recordFailure(err)
	}

	hostCfg := sysbackup.HostPathsConfig{
		BaseDir:            *baseDir,
		BackupConfigDir:    *backupConfigDir,
		CaddyEnvPath:       *caddyEnvPath,
		CaddyfilePath:      *caddyfilePath,
		IncludeInternalTLS: settings.IncludeInternalTLS,
	}

	secretsEnvPath, err := hostCfg.ResolveHostPath("opt/arkfile/etc/secrets.env")
	if err != nil {
		return recordFailure(err)
	}
	userSecretPath, err := hostCfg.ResolveHostPath("opt/arkfile/etc/keys/user-secret-master.bin")
	if err != nil {
		return recordFailure(err)
	}

	secretsMap, err := sqlitecheck.ParseEnvFile(secretsEnvPath)
	if err != nil {
		return recordFailure(err)
	}

	ep, err := sysbackup.RqliteEndpointFromEnvMap(secretsMap)
	if err != nil {
		return recordFailure(err)
	}
	if *rqliteURL != "" {
		ep.BaseURL = strings.TrimRight(*rqliteURL, "/")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()

	rqStatus, err := ep.FetchStatus(ctx)
	if err != nil {
		return recordFailure(err)
	}
	if !rqStatus.Ready {
		return recordFailure(errors.New("rqlite reported not ready"))
	}

	stagedSQLite := filepath.Join(runStageDir, "rqlite.sqlite")
	if _, err := ep.DownloadConsistentSnapshot(ctx, stagedSQLite); err != nil {
		return recordFailure(err)
	}

	stagedFiles, err := sysbackup.CollectHostFiles(hostCfg)
	if err != nil {
		return recordFailure(err)
	}

	consistency, err := sqlitecheck.VerifySnapshotAndKeys(stagedSQLite, secretsEnvPath, userSecretPath, false)
	if err != nil {
		return recordFailure(err)
	}

	domain := resolveDomainFromSecretsMap(secretsMap)
	deployedVer := readOptionalTrimmedFile(filepath.Join(*baseDir, "etc", "deployed-version"))
	if deployedVer == "" {
		deployedVer = config.Version
	}

	archiveTS := attemptTime
	filename := sysbackup.FormatArchiveFilename(domain, archiveTS)
	for {
		if _, existsErr := os.Stat(filepath.Join(settings.BackupDir, filename)); errors.Is(existsErr, os.ErrNotExist) {
			break
		}
		archiveTS = archiveTS.Add(1 * time.Second)
		filename = sysbackup.FormatArchiveFilename(domain, archiveTS)
	}

	groupGID := lookupGroupGID(settings.BackupGroupName)

	var builtManifest *sysbackup.Manifest
	writeRes, err := sysbackup.WriteArchiveAtomic(settings.BackupDir, filename, groupGID, func(w io.Writer) error {
		m, cerr := sysbackup.CreateEncryptedArchive(w, sysbackup.BundleInput{
			SQLitePath:       stagedSQLite,
			Files:            stagedFiles,
			ArkfileDomain:    domain,
			DeployedVersion:  deployedVer,
			BinaryVersion:    config.Version,
			RqliteRaftIndex:  rqStatus.RaftIndex,
			RecipientShortFP: recipient.ShortFingerprint,
			RowCounts:        consistency.RowCounts,
			CreatedAtUTC:     archiveTS,
		}, recipient, sysbackup.DefaultChunkPlaintextSize)
		if cerr != nil {
			return cerr
		}
		builtManifest = m
		return nil
	})
	if err != nil {
		return recordFailure(err)
	}

	pruned, pruneErr := sysbackup.PruneOldArchives(settings.BackupDir, settings.KeepCount)

	newState := sysbackup.BackupRunState{
		LastAttemptUTC:      attemptTime.Format(time.RFC3339),
		LastSuccessUTC:      time.Now().UTC().Format(time.RFC3339),
		LastStatus:          "ok",
		LastArchiveFilename: writeRes.Filename,
		LastArchiveSHA256:   writeRes.SHA256Hex,
		LastArchiveBytes:    writeRes.SizeBytes,
		LastRqliteRaftIndex: rqStatus.RaftIndex,
		RecipientShortFP:    recipient.ShortFingerprint,
	}
	if pruneErr != nil {
		newState.LastError = fmt.Sprintf("archive written, but pruning failed: %v", pruneErr)
	}
	_ = sysbackup.SaveBackupRunState(*stateFile, newState)

	if pruneErr != nil {
		return pruneErr
	}

	if *jsonOut {
		return printJSON(map[string]interface{}{
			"status":         "ok",
			"archive_path":   writeRes.ArchivePath,
			"sidecar_path":   writeRes.SidecarPath,
			"filename":       writeRes.Filename,
			"size_bytes":     writeRes.SizeBytes,
			"sha256":         writeRes.SHA256Hex,
			"pruned":         pruned,
			"manifest":       builtManifest,
			"system_keys_ok": consistency.SystemKeysVerified,
		})
	}

	fmt.Printf("[OK] Encrypted system backup created: %s (%s)\n", writeRes.ArchivePath, formatFileSize(writeRes.SizeBytes))
	fmt.Printf("     SHA-256 sidecar:   %s\n", writeRes.SidecarPath)
	fmt.Printf("     Short fingerprint: %s\n", recipient.ShortFingerprint)
	fmt.Printf("     rqlite Raft index: %d (users=%d, files=%d, system_keys_verified=%d)\n",
		rqStatus.RaftIndex, consistency.RowCounts.Users, consistency.RowCounts.FileMetadata, consistency.SystemKeysVerified)
	if len(pruned) > 0 {
		fmt.Printf("     Pruned %d older archive(s) (kept newest %d): %s\n", len(pruned), settings.KeepCount, strings.Join(pruned, ", "))
	}
	return nil
}

func resolveDomainFromSecretsMap(m map[string]string) string {
	if d := strings.TrimSpace(m["ARKFILE_DOMAIN"]); d != "" {
		return d
	}
	if b := strings.TrimSpace(m["BASE_URL"]); b != "" {
		if u, err := url.Parse(b); err == nil && u.Hostname() != "" {
			return u.Hostname()
		}
	}
	if d := strings.TrimSpace(m["DOMAIN"]); d != "" {
		return d
	}
	return "localhost"
}

func readOptionalTrimmedFile(p string) string {
	b, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func lookupGroupGID(groupName string) int {
	if groupName == "" {
		return -1
	}
	g, err := user.LookupGroup(groupName)
	if err != nil {
		return -1
	}
	gid, err := strconv.Atoi(g.Gid)
	if err != nil {
		return -1
	}
	return gid
}

func handleBackupDecrypt(args []string) error {
	fs := flag.NewFlagSet("backup decrypt", flag.ExitOnError)
	inPath := fs.String("in", "", "Input .arksysbackup file path (required)")
	outDir := fs.String("out", "", "Output directory for extracted bundle (required; must be new or empty)")
	passwordStdin := fs.Bool("password-stdin", false, "Read backup passphrase from stdin (non-interactive automation only)")
	jsonOut := fs.Bool("json", false, "Output as JSON")

	fs.Usage = func() {
		fmt.Fprint(fs.Output(), `Usage: arkfile-admin backup decrypt --in FILE.arksysbackup --out DIR [FLAGS]

Decrypt, authenticate, and extract a .arksysbackup archive into a new or empty directory.
By default (when --password-stdin is omitted), prompts interactively on the terminal
with echo disabled.

FLAGS:
`)
		fs.PrintDefaults()
	}

	if err := fs.Parse(args); err != nil {
		return err
	}
	if *inPath == "" || *outDir == "" {
		return fmt.Errorf("--in and --out are required")
	}

	f, err := os.Open(*inPath)
	if err != nil {
		return err
	}
	defer f.Close()

	pw, releasePW, err := sysbackup.ReadBackupPassphrase("Enter backup passphrase: ", *passwordStdin)
	if err != nil {
		return err
	}
	defer releasePW()

	manifest, hdr, err := sysbackup.DecryptAndExtractArchive(f, pw, *outDir)
	if err != nil {
		return err
	}

	if *jsonOut {
		return printJSON(map[string]interface{}{
			"status":     "ok",
			"output_dir": *outDir,
			"header":     hdr,
			"manifest":   manifest,
		})
	}

	fmt.Printf("[OK] Backup archive decrypted and verified into %s\n", *outDir)
	fmt.Printf("     Domain:            %s\n", manifest.ArkfileDomain)
	fmt.Printf("     Created (UTC):     %s\n", manifest.CreatedAtUTC)
	fmt.Printf("     Short fingerprint: %s\n", hdr.ShortFingerprint)
	fmt.Printf("     Files verified:    %d\n", len(manifest.Files))
	return nil
}

func handleBackupVerify(args []string) error {
	fs := flag.NewFlagSet("backup verify", flag.ExitOnError)
	inPath := fs.String("in", "", "Input .arksysbackup file path (required)")
	passwordStdin := fs.Bool("password-stdin", false, "Read backup passphrase from stdin (non-interactive automation only)")
	jsonOut := fs.Bool("json", false, "Output as JSON")

	fs.Usage = func() {
		fmt.Fprint(fs.Output(), `Usage: arkfile-admin backup verify --in FILE.arksysbackup [FLAGS]

Decrypt and verify every AEAD chunk, path whitelist rule, and SHA-256 digest in a
.arksysbackup archive without writing any plaintext files to disk.
By default (when --password-stdin is omitted), prompts interactively on the terminal
with echo disabled.

FLAGS:
`)
		fs.PrintDefaults()
	}

	if err := fs.Parse(args); err != nil {
		return err
	}
	if *inPath == "" {
		return fmt.Errorf("--in is required")
	}

	f, err := os.Open(*inPath)
	if err != nil {
		return err
	}
	defer f.Close()

	pw, releasePW, err := sysbackup.ReadBackupPassphrase("Enter backup passphrase: ", *passwordStdin)
	if err != nil {
		return err
	}
	defer releasePW()

	manifest, hdr, err := sysbackup.VerifyEncryptedArchive(f, pw)
	if err != nil {
		return err
	}

	if *jsonOut {
		return printJSON(map[string]interface{}{
			"status":   "verified",
			"header":   hdr,
			"manifest": manifest,
		})
	}

	fmt.Printf("[OK] Backup archive verified (no plaintext written to disk)\n")
	fmt.Printf("     Domain:            %s\n", manifest.ArkfileDomain)
	fmt.Printf("     Created (UTC):     %s\n", manifest.CreatedAtUTC)
	fmt.Printf("     Short fingerprint: %s\n", hdr.ShortFingerprint)
	fmt.Printf("     SQLite SHA-256:    %s (%d bytes)\n", manifest.SQLiteSHA256Hex, manifest.SQLiteSizeBytes)
	fmt.Printf("     Files verified:    %d\n", len(manifest.Files))
	fmt.Printf("     Users / Files:     %d / %d\n", manifest.RowCounts.Users, manifest.RowCounts.FileMetadata)
	return nil
}

func handleBackupInspect(args []string) error {
	fs := flag.NewFlagSet("backup inspect", flag.ExitOnError)
	inPath := fs.String("in", "", "Input .arksysbackup file path (required)")
	jsonOut := fs.Bool("json", false, "Output as JSON")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if *inPath == "" {
		return fmt.Errorf("--in is required")
	}

	f, err := os.Open(*inPath)
	if err != nil {
		return err
	}
	defer f.Close()

	info, err := sysbackup.InspectArchiveHeader(f)
	if err != nil {
		return err
	}
	if *jsonOut {
		return printJSON(info)
	}

	fmt.Printf("Archive format version: %d\n", info.FormatVersion)
	fmt.Printf("Cipher suite:           %s (id=%d)\n", info.Suite, info.SuiteID)
	fmt.Printf("Short fingerprint:      %s\n", info.ShortFingerprint)
	fmt.Printf("Recipient SHA-256:      %s\n", info.FingerprintHex)
	fmt.Printf("Chunk plaintext size:   %d bytes\n", info.ChunkPlaintextSize)
	fmt.Printf("KDF Argon2id:           m=%d KiB, t=%d, p=%d\n", info.KDF.MemoryKiB, info.KDF.TimeCost, info.KDF.Parallelism)
	return nil
}

func handleBackupRestore(args []string) error {
	fs := flag.NewFlagSet("backup restore", flag.ExitOnError)
	fromDir := fs.String("from", "", "Path to decrypted and verified backup staging directory")
	fromEncrypted := fs.String("from-encrypted", "", "Path to .arksysbackup file (local/home-lab single-step decrypt+restore)")
	passwordStdin := fs.Bool("password-stdin", false, "Read backup passphrase from stdin (with --from-encrypted)")
	dryRun := fs.Bool("dry-run", false, "Validate bundle, keys, and SQLite integrity and display plan without modifying host")
	confirm := fs.Bool("confirm", false, "Confirm live restoration")
	forceOverwrite := fs.Bool("force-overwrite", false, "Permit overwriting an existing populated Arkfile deployment")
	allowVersionMismatch := fs.Bool("allow-version-mismatch", false, "Allow restoring a backup created by a newer Arkfile version")
	skipInternalTLS := fs.Bool("skip-internal-tls", false, "Do not overwrite internal TLS certificates from backup")
	noStartCaddy := fs.Bool("no-start-caddy", false, "Do not start Caddy after restore (useful during staged DNS migration)")
	cleanupStaging := fs.Bool("cleanup-staging", false, "Delete the --from staging directory after a successful restore")
	skipServiceControl := fs.Bool("skip-service-control", false, "Skip systemd stop/start and readyz checks (unit tests only)")
	baseDir := fs.String("base-dir", "/opt/arkfile", "Arkfile installation directory")
	backupConfigDir := fs.String("backup-config-dir", sysbackup.DefaultBackupConfigDir, "Backup config directory")
	caddyEnvPath := fs.String("caddy-env-path", "/var/lib/caddy/caddy-env", "Path to Caddy env file")
	caddyfilePath := fs.String("caddyfile-path", "/etc/caddy/Caddyfile", "Path to Caddyfile")
	preRestoreDir := fs.String("pre-restore-backup-dir", "/root", "Directory to store pre-restore safety copy when overwriting")
	rqliteURL := fs.String("rqlite-url", "", "Override rqlite HTTP URL (unit tests only)")

	if err := fs.Parse(args); err != nil {
		return err
	}

	if (*fromDir == "" && *fromEncrypted == "") || (*fromDir != "" && *fromEncrypted != "") {
		return errors.New("specify exactly one of --from <staging-dir> or --from-encrypted <archive.arksysbackup>")
	}
	if !*dryRun && !*confirm {
		return errors.New("refusing live restore without --confirm (run with --dry-run first to inspect)")
	}
	if !*dryRun && !*skipServiceControl && os.Geteuid() != 0 {
		return errors.New("live backup restore must run as root (use sudo)")
	}

	bundleDir := *fromDir
	if *fromEncrypted != "" {
		f, err := os.Open(*fromEncrypted)
		if err != nil {
			return err
		}
		defer f.Close()

		pw, releasePW, err := sysbackup.ReadBackupPassphrase("Enter backup passphrase: ", *passwordStdin)
		if err != nil {
			return err
		}

		tmpParent := "/run"
		if st, serr := os.Stat(tmpParent); serr != nil || !st.IsDir() || os.Geteuid() != 0 {
			tmpParent = os.TempDir()
		}
		tmpBase, err := os.MkdirTemp(tmpParent, "arkfile-restore-*")
		if err != nil {
			releasePW()
			return err
		}
		_ = os.Chmod(tmpBase, 0700)
		defer os.RemoveAll(tmpBase)

		extractTarget := filepath.Join(tmpBase, "bundle")
		_, _, err = sysbackup.DecryptAndExtractArchive(f, pw, extractTarget)
		releasePW()
		if err != nil {
			return err
		}
		bundleDir = extractTarget
	}

	// Step 1: Pre-flight manifest, whitelist, SQLite integrity, and cryptographic key consistency checks.
	manifest, err := sysbackup.VerifyExtractedBundleDir(bundleDir)
	if err != nil {
		return fmt.Errorf("bundle verification failed: %w", err)
	}

	stagedSQLite := filepath.Join(bundleDir, "rqlite.sqlite")
	stagedSecrets := filepath.Join(bundleDir, "files", "opt", "arkfile", "etc", "secrets.env")
	stagedUserMaster := filepath.Join(bundleDir, "files", "opt", "arkfile", "etc", "keys", "user-secret-master.bin")

	consistency, err := sqlitecheck.VerifySnapshotAndKeys(stagedSQLite, stagedSecrets, stagedUserMaster, true)
	if err != nil {
		return fmt.Errorf("pre-restore consistency verification failed: %w", err)
	}

	if !*allowVersionMismatch {
		if err := checkBackupVersionCompatibility(manifest.BinaryVersion, config.Version); err != nil {
			return err
		}
	}

	hostCfg := sysbackup.HostPathsConfig{
		BaseDir:            *baseDir,
		BackupConfigDir:    *backupConfigDir,
		CaddyEnvPath:       *caddyEnvPath,
		CaddyfilePath:      *caddyfilePath,
		IncludeInternalTLS: !*skipInternalTLS,
	}

	type restoreFilePlan struct {
		entry      sysbackup.ManifestFileEntry
		spec       sysbackup.PermittedPathSpec
		stagedPath string
		targetPath string
	}
	var filePlans []restoreFilePlan
	hasSeaweedConfig := false
	hasCaddyfile := false
	for _, entry := range manifest.Files {
		spec, ok := sysbackup.LookupPermittedPath(entry.ArchiveRelPath)
		if !ok {
			return fmt.Errorf("manifest path %q is not in restore whitelist", entry.ArchiveRelPath)
		}
		if spec.IsInternalTLS && *skipInternalTLS {
			continue
		}
		targetPath, err := hostCfg.ResolveHostPath(entry.ArchiveRelPath)
		if err != nil {
			return err
		}
		if entry.ArchiveRelPath == "opt/arkfile/etc/seaweedfs-s3.json" {
			hasSeaweedConfig = true
		}
		if entry.ArchiveRelPath == "etc/caddy/Caddyfile" {
			hasCaddyfile = true
		}
		filePlans = append(filePlans, restoreFilePlan{
			entry:      entry,
			spec:       spec,
			stagedPath: filepath.Join(bundleDir, "files", filepath.FromSlash(entry.ArchiveRelPath)),
			targetPath: targetPath,
		})
	}

	if *dryRun {
		fmt.Println("Backup Restore Dry-Run (NO changes made)")
		fmt.Printf("  Domain:               %s\n", manifest.ArkfileDomain)
		fmt.Printf("  Backup created (UTC): %s\n", manifest.CreatedAtUTC)
		fmt.Printf("  Backup version:       deployed=%s, binary=%s (installed=%s)\n",
			manifest.DeployedVersion, manifest.BinaryVersion, config.Version)
		fmt.Printf("  rqlite Raft index:    %d\n", manifest.RqliteRaftIndex)
		fmt.Printf("  SQLite integrity:     OK (%d bytes, system_keys verified=%d)\n",
			manifest.SQLiteSizeBytes, consistency.SystemKeysVerified)
		fmt.Printf("  Database rows:        users=%d, files=%d, locations=%d, shares=%d, providers=%d\n",
			consistency.RowCounts.Users, consistency.RowCounts.FileMetadata,
			consistency.RowCounts.FileStorageLocations, consistency.RowCounts.FileShareKeys,
			consistency.RowCounts.StorageProviders)
		fmt.Printf("  Files to restore (%d):\n", len(filePlans))
		for _, fp := range filePlans {
			fmt.Printf("    %s -> %s (mode %04o %s:%s)\n",
				fp.entry.ArchiveRelPath, fp.targetPath, fp.spec.ExpectedMode, fp.spec.Owner, fp.spec.Group)
		}
		return nil
	}

	// Step 2: Refuse to overwrite existing live data without --force-overwrite; create pre-restore safety copy when overwriting.
	liveSecretsPath := filepath.Join(*baseDir, "etc", "secrets.env")
	liveRqliteDataDir := filepath.Join(*baseDir, "var", "lib", "database", "data")
	existingInstall := pathExists(liveSecretsPath) || pathExists(liveRqliteDataDir)
	if existingInstall && !*forceOverwrite {
		return fmt.Errorf("existing Arkfile state detected under %s; pass --force-overwrite to replace it", *baseDir)
	}

	// Step 3: Quiesce services before touching files or database.
	if !*skipServiceControl {
		stopSystemdUnitIfPresent("caddy")
		stopSystemdUnitIfPresent("arkfile")
		if hasSeaweedConfig {
			stopSystemdUnitIfPresent("seaweedfs")
		}
		stopSystemdUnitIfPresent("rqlite")
	}

	if existingInstall {
		safetyDir := filepath.Join(*preRestoreDir, fmt.Sprintf("arkfile-pre-restore-%s", time.Now().UTC().Format("20060102-150405Z")))
		if err := createPreRestoreSafetyCopy(*baseDir, safetyDir); err != nil {
			return fmt.Errorf("failed creating pre-restore safety backup in %s: %w", safetyDir, err)
		}
		fmt.Printf("[INFO] Pre-restore safety copy saved to %s\n", safetyDir)
	}

	// Step 4: Prepare directory structure and atomically install restored files.
	if err := ensureRestoreDirectories(*baseDir, *backupConfigDir); err != nil {
		return err
	}

	for _, fp := range filePlans {
		if (fp.spec.Owner == "caddy" || fp.entry.ArchiveRelPath == "etc/caddy/Caddyfile") && !caddyInstalledOnHost() && *caddyEnvPath == "/var/lib/caddy/caddy-env" {
			// Local deployments without Caddy do not have a caddy user or /usr/local/bin/caddy; skip Caddy artifacts safely.
			fmt.Printf("[INFO] Skipping %s (Caddy not installed on this host)\n", fp.targetPath)
			continue
		}
		if err := installRestoredFileAtomic(fp.stagedPath, fp.targetPath, os.FileMode(fp.spec.ExpectedMode), fp.spec.Owner, fp.spec.Group); err != nil {
			return fmt.Errorf("failed restoring %s: %w", fp.targetPath, err)
		}
	}

	applySELinuxRestoreconIfEnforcing(*caddyfilePath, *caddyEnvPath)

	secretsMap, err := sqlitecheck.ParseEnvFile(liveSecretsPath)
	if err != nil {
		return err
	}

	if hasCaddyfile && pathExists(*caddyfilePath) && caddyInstalledOnHost() && !*skipServiceControl {
		if err := validateRestoredCaddyfile(*caddyfilePath, *caddyEnvPath); err != nil {
			return err
		}
	}

	// Step 5: Clean rqlite restore via POST /boot (or /db/load fallback).
	dbParentDir := filepath.Join(*baseDir, "var", "lib", "database")
	if err := os.MkdirAll(dbParentDir, 0750); err != nil {
		return err
	}
	chownByNameBestEffort(dbParentDir, "arkfile", "arkfile")

	if !*skipServiceControl {
		if err := os.RemoveAll(liveRqliteDataDir); err != nil {
			return fmt.Errorf("failed clearing stale rqlite data directory %s: %w", liveRqliteDataDir, err)
		}
		if err := startSystemdUnit("rqlite"); err != nil {
			return err
		}
	}

	ep, err := sysbackup.RqliteEndpointFromEnvMap(secretsMap)
	if err != nil {
		return err
	}
	if *rqliteURL != "" {
		ep.BaseURL = strings.TrimRight(*rqliteURL, "/")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()

	if err := waitForRqliteReady(ctx, ep, 60*time.Second); err != nil {
		return err
	}
	if err := ep.RestoreSQLiteSnapshot(ctx, stagedSQLite, true); err != nil {
		return err
	}

	// Re-verify live rqlite row counts after load.
	if err := verifyRestoredRqliteCounts(ctx, ep, consistency.RowCounts); err != nil {
		return err
	}

	// Step 6: Start SeaweedFS (if local), Arkfile, verify /readyz, and optionally start Caddy.
	if !*skipServiceControl {
		if isLocalSeaweedConfigured(secretsMap) && systemdUnitExists("seaweedfs.service") {
			if err := startSystemdUnit("seaweedfs"); err != nil {
				return err
			}
			_ = waitForHTTPStatus("http://127.0.0.1:9332/status", 30*time.Second)
		}

		if err := startSystemdUnit("arkfile"); err != nil {
			return err
		}
		tlsPort := strings.TrimSpace(secretsMap["TLS_PORT"])
		if tlsPort == "" {
			tlsPort = "8443"
		}
		if err := waitForArkfileReadyz(tlsPort, 45*time.Second); err != nil {
			return err
		}

		if !*noStartCaddy && systemdUnitExists("caddy.service") && pathExists(*caddyfilePath) {
			if err := startSystemdUnit("caddy"); err != nil {
				return err
			}
		}
	}

	if *cleanupStaging && *fromDir != "" {
		_ = os.RemoveAll(*fromDir)
	}

	fmt.Printf("[OK] System backup restore complete for domain %s\n", manifest.ArkfileDomain)
	fmt.Printf("     Restored users=%d, files=%d, storage_locations=%d, shares=%d\n",
		consistency.RowCounts.Users, consistency.RowCounts.FileMetadata,
		consistency.RowCounts.FileStorageLocations, consistency.RowCounts.FileShareKeys)
	if *fromDir != "" && !*cleanupStaging {
		fmt.Printf("     Remove your decrypted staging bundle when finished: sudo rm -rf %s\n", *fromDir)
	}
	return nil
}

func checkBackupVersionCompatibility(backupVer, installedVer string) error {
	bmaj, bmin, bpat, bok := parseSimpleSemver(backupVer)
	imaj, imin, ipat, iok := parseSimpleSemver(installedVer)
	if !bok || !iok {
		return nil
	}
	if bmaj > imaj || (bmaj == imaj && bmin > imin) || (bmaj == imaj && bmin == imin && bpat > ipat) {
		return fmt.Errorf("backup archive came from newer binary %s while installed binary is %s; upgrade Arkfile first or pass --allow-version-mismatch", backupVer, installedVer)
	}
	return nil
}

func parseSimpleSemver(v string) (int, int, int, bool) {
	v = strings.TrimSpace(strings.TrimPrefix(v, "v"))
	if idx := strings.IndexByte(v, '-'); idx > 0 {
		v = v[:idx]
	}
	parts := strings.Split(v, ".")
	if len(parts) != 3 {
		return 0, 0, 0, false
	}
	maj, err1 := strconv.Atoi(parts[0])
	min, err2 := strconv.Atoi(parts[1])
	pat, err3 := strconv.Atoi(parts[2])
	if err1 != nil || err2 != nil || err3 != nil {
		return 0, 0, 0, false
	}
	return maj, min, pat, true
}

func pathExists(p string) bool {
	_, err := os.Lstat(p)
	return err == nil
}

func createPreRestoreSafetyCopy(baseDir, safetyDir string) error {
	if err := os.MkdirAll(safetyDir, 0700); err != nil {
		return err
	}
	etcDir := filepath.Join(baseDir, "etc")
	if pathExists(etcDir) {
		if out, err := exec.Command("cp", "-a", etcDir, filepath.Join(safetyDir, "etc")).CombinedOutput(); err != nil {
			return fmt.Errorf("cp etc failed: %v (%s)", err, strings.TrimSpace(string(out)))
		}
	}
	dbDir := filepath.Join(baseDir, "var", "lib", "database")
	if pathExists(dbDir) {
		if out, err := exec.Command("cp", "-a", dbDir, filepath.Join(safetyDir, "database")).CombinedOutput(); err != nil {
			return fmt.Errorf("cp database failed: %v (%s)", err, strings.TrimSpace(string(out)))
		}
	}
	return nil
}

func ensureRestoreDirectories(baseDir, backupCfgDir string) error {
	arkfileDirs755 := []string{
		baseDir,
		filepath.Join(baseDir, "etc"),
		filepath.Join(baseDir, "etc", "keys"),
		filepath.Join(baseDir, "etc", "keys", "tls"),
		filepath.Join(baseDir, "etc", "keys", "tls", "ca"),
	}
	for _, d := range arkfileDirs755 {
		if err := os.MkdirAll(d, 0755); err != nil {
			return err
		}
		if d != baseDir {
			chownByNameBestEffort(d, "arkfile", "arkfile")
		}
		_ = os.Chmod(d, 0755)
	}

	arkfileDirs700 := []string{
		filepath.Join(baseDir, "etc", "keys", "opaque"),
		filepath.Join(baseDir, "etc", "keys", "backups"),
		filepath.Join(baseDir, "etc", "keys", "tls", "arkfile"),
		filepath.Join(baseDir, "etc", "keys", "tls", "rqlite"),
		filepath.Join(baseDir, "etc", "keys", "tls", "seaweedfs"),
	}
	for _, d := range arkfileDirs700 {
		if err := os.MkdirAll(d, 0700); err != nil {
			return err
		}
		chownByNameBestEffort(d, "arkfile", "arkfile")
		_ = os.Chmod(d, 0700)
	}

	if err := os.MkdirAll(backupCfgDir, 0700); err != nil {
		return err
	}
	if os.Geteuid() == 0 {
		_ = os.Chown(backupCfgDir, 0, 0)
	}
	_ = os.Chmod(backupCfgDir, 0700)
	return nil
}

func installRestoredFileAtomic(srcPath, dstPath string, mode os.FileMode, ownerName, groupName string) error {
	parent := filepath.Dir(dstPath)
	if err := os.MkdirAll(parent, 0755); err != nil {
		return err
	}
	if ownerName == "caddy" {
		chownByNameBestEffort(parent, "caddy", "caddy")
	}

	in, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer in.Close()

	tmpPath := fmt.Sprintf("%s.restore.%d.tmp", dstPath, time.Now().UnixNano())
	out, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := out.Sync(); err != nil {
		out.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}

	chownByNameBestEffort(tmpPath, ownerName, groupName)
	if err := os.Chmod(tmpPath, mode); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	// If existing target is mode 0400 (such as user-secret-master.bin), os.Rename on POSIX replaces the directory entry cleanly.
	if err := os.Rename(tmpPath, dstPath); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}

func chownByNameBestEffort(targetPath, ownerName, groupName string) {
	if os.Geteuid() != 0 {
		return
	}
	uid := 0
	gid := 0
	if ownerName != "" && ownerName != "root" {
		u, err := user.Lookup(ownerName)
		if err != nil {
			return
		}
		parsedUID, err := strconv.Atoi(u.Uid)
		if err != nil {
			return
		}
		uid = parsedUID
	}
	if groupName != "" && groupName != "root" {
		g, err := user.LookupGroup(groupName)
		if err != nil {
			return
		}
		parsedGID, err := strconv.Atoi(g.Gid)
		if err != nil {
			return
		}
		gid = parsedGID
	}
	_ = os.Chown(targetPath, uid, gid)
}

func caddyInstalledOnHost() bool {
	if pathExists("/usr/local/bin/caddy") {
		return true
	}
	_, err := exec.LookPath("caddy")
	return err == nil
}

func applySELinuxRestoreconIfEnforcing(caddyfilePath, caddyEnvPath string) {
	getenforceBin, err := exec.LookPath("getenforce")
	if err != nil {
		return
	}
	out, err := exec.Command(getenforceBin).Output()
	if err != nil || strings.TrimSpace(string(out)) != "Enforcing" {
		return
	}
	restoreconBin, err := exec.LookPath("restorecon")
	if err != nil {
		return
	}
	_ = exec.Command(restoreconBin, "-R", filepath.Dir(caddyfilePath), filepath.Dir(caddyEnvPath)).Run()
	if pathExists(caddyEnvPath) {
		chownByNameBestEffort(caddyEnvPath, "caddy", "caddy")
		_ = os.Chmod(caddyEnvPath, 0600)
	}
}

func validateRestoredCaddyfile(caddyfilePath, caddyEnvPath string) error {
	caddyBin := "/usr/local/bin/caddy"
	if !pathExists(caddyBin) {
		var err error
		caddyBin, err = exec.LookPath("caddy")
		if err != nil {
			return nil
		}
	}
	cmd := exec.Command(caddyBin, "validate", "--config", caddyfilePath)
	cmd.Env = os.Environ()
	if pathExists(caddyEnvPath) {
		if envMap, err := sqlitecheck.ParseEnvFile(caddyEnvPath); err == nil {
			for k, v := range envMap {
				cmd.Env = append(cmd.Env, k+"="+v)
			}
		}
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("restored Caddyfile failed validation: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func systemdUnitExists(unitName string) bool {
	if _, err := exec.LookPath("systemctl"); err != nil {
		return false
	}
	if pathExists(filepath.Join("/etc/systemd/system", unitName)) || pathExists(filepath.Join("/lib/systemd/system", unitName)) {
		return true
	}
	return false
}

func stopSystemdUnitIfPresent(service string) {
	if _, err := exec.LookPath("systemctl"); err != nil {
		return
	}
	if exec.Command("systemctl", "is-active", "--quiet", service).Run() == nil {
		_ = exec.Command("systemctl", "stop", service).Run()
	}
}

func startSystemdUnit(service string) error {
	out, err := exec.Command("systemctl", "start", service).CombinedOutput()
	if err != nil {
		return fmt.Errorf("failed starting %s: %v (%s)", service, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func waitForRqliteReady(ctx context.Context, ep sysbackup.RqliteEndpoint, maxWait time.Duration) error {
	deadline := time.Now().Add(maxWait)
	var lastErr error
	for time.Now().Before(deadline) {
		st, err := ep.FetchStatus(ctx)
		if err == nil && st.Ready {
			return nil
		}
		lastErr = err
		time.Sleep(1 * time.Second)
	}
	return fmt.Errorf("timed out waiting for rqlite to become ready: %v", lastErr)
}

func verifyRestoredRqliteCounts(ctx context.Context, ep sysbackup.RqliteEndpoint, expected sysbackup.TableRowCounts) error {
	gotUsers, err := ep.QueryTableCount(ctx, "users")
	if err != nil {
		return fmt.Errorf("failed verifying restored users table: %w", err)
	}
	gotSysKeys, err := ep.QueryTableCount(ctx, "system_keys")
	if err != nil {
		return fmt.Errorf("failed verifying restored system_keys table: %w", err)
	}
	if gotUsers != expected.Users || gotSysKeys != expected.SystemKeys {
		return fmt.Errorf("restored rqlite row counts mismatch: got users=%d system_keys=%d, expected users=%d system_keys=%d",
			gotUsers, gotSysKeys, expected.Users, expected.SystemKeys)
	}
	return nil
}

func isLocalSeaweedConfigured(secretsMap map[string]string) bool {
	if strings.TrimSpace(secretsMap["STORAGE_PROVIDER_1"]) != "generic-s3" {
		return false
	}
	ep := strings.TrimSpace(secretsMap["STORAGE_1_ENDPOINT"])
	return ep == "" || strings.Contains(ep, "localhost") || strings.Contains(ep, "127.0.0.1")
}

func waitForHTTPStatus(targetURL string, maxWait time.Duration) error {
	client := &http.Client{Timeout: 3 * time.Second}
	deadline := time.Now().Add(maxWait)
	for time.Now().Before(deadline) {
		resp, err := client.Get(targetURL)
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return nil
			}
		}
		time.Sleep(1 * time.Second)
	}
	return fmt.Errorf("timed out waiting for %s", targetURL)
}

func waitForArkfileReadyz(tlsPort string, maxWait time.Duration) error {
	client := &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion:         tls.VersionTLS13,
				InsecureSkipVerify: true, // Loopback health probe against self-signed internal cert
			},
		},
	}
	target := fmt.Sprintf("https://127.0.0.1:%s/readyz", tlsPort)
	deadline := time.Now().Add(maxWait)
	for time.Now().Before(deadline) {
		resp, err := client.Get(target)
		if err == nil {
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK && strings.Contains(string(body), `"status":"ready"`) {
				return nil
			}
		}
		time.Sleep(2 * time.Second)
	}
	return fmt.Errorf("timed out waiting for Arkfile readiness at %s", target)
}
