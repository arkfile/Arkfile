// arkfile-backup-key - Standalone static offline key-ceremony and archive recovery tool.
// Built with CGO_ENABLED=0 so it runs portably on airgapped Linux live systems (such as Tails)
// without host shared-library dependencies.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"github.com/arkfile/Arkfile/config"
	"github.com/arkfile/Arkfile/sysbackup"
)

const usageText = `arkfile-backup-key - Offline system backup key ceremony and recovery tool

USAGE:
    arkfile-backup-key <command> [flags]

COMMANDS:
    keygen     Generate a hybrid ML-KEM-1024 + P-384 public recipient.json from a passphrase or physical dice rolls
    decrypt    Decrypt, authenticate, and extract a .arksysbackup archive to a directory
    verify     Decrypt and verify a .arksysbackup archive without writing plaintext files to disk
    inspect    Display the public header metadata of a .arksysbackup archive (no passphrase required)
    version    Print version information

EXAMPLES:
    # Offline passphrase ceremony -- prompts interactively on the terminal with echo disabled
    # (32+ char 4-class random password or 12+ EFF Large Wordlist words with 8+ distinct):
    arkfile-backup-key keygen --out ./recipient.json

    # Airgapped / Tails physical dice ceremony (prompts for 12 five-dice rolls, then verifies re-entry):
    arkfile-backup-key keygen --dice --out /media/amnesia/USB/recipient.json

    # Periodic restore drill (prompts interactively for passphrase with echo disabled):
    arkfile-backup-key verify --in ./arkfile-backup-example.com-20261210-033000Z.arksysbackup

    # Emergency decrypt for recovery (prompts interactively for passphrase with echo disabled):
    arkfile-backup-key decrypt --in ./arkfile-backup-example.com-20261210-033000Z.arksysbackup --out ./recovered-bundle
`

func main() {
	sysbackup.HardenProcessMemory()

	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usageText)
		os.Exit(1)
	}

	switch os.Args[1] {
	case "keygen":
		if err := runKeygen(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "[X] keygen failed: %v\n", err)
			os.Exit(1)
		}
	case "decrypt":
		if err := runDecrypt(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "[X] decrypt failed: %v\n", err)
			os.Exit(1)
		}
	case "verify":
		if err := runVerify(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "[X] verify failed: %v\n", err)
			os.Exit(1)
		}
	case "inspect":
		if err := runInspect(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "[X] inspect failed: %v\n", err)
			os.Exit(1)
		}
	case "version", "--version", "-V":
		fmt.Printf("arkfile-backup-key %s (commit %s)\n", config.Version, config.GitCommit)
	case "help", "--help", "-h":
		fmt.Print(usageText)
	default:
		fmt.Fprintf(os.Stderr, "[X] unknown command %q\n\n%s", os.Args[1], usageText)
		os.Exit(1)
	}
}

func runKeygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	outPath := fs.String("out", "", "Output path for public recipient.json (required)")
	dice := fs.Bool("dice", false, "Roll physical six-sided dice using the embedded EFF Large Wordlist")
	words := fs.Int("words", sysbackup.MinDicewareWordCount, "Number of diceware words when --dice is set (12..20)")
	diceRolls := fs.String("dice-rolls", "", "Comma-separated 5-digit dice rolls (non-interactive automation/testing only)")
	passwordStdin := fs.Bool("password-stdin", false, "Read backup passphrase from stdin (non-interactive automation/testing only)")
	allowCustom := fs.Bool("allow-custom-wordlist", false, "Accept 12+ alphabetic words (at least 8 distinct) from a non-EFF diceware wordlist")
	force := fs.Bool("force", false, "Overwrite output file if it already exists")
	argonMemKiB := fs.Uint("kdf-memory-kib", uint(sysbackup.DefaultArgonMemoryKiB), "Argon2id memory parameter in KiB")
	argonTime := fs.Uint("kdf-time", uint(sysbackup.DefaultArgonTime), "Argon2id iteration count")
	argonThreads := fs.Uint("kdf-parallelism", uint(sysbackup.DefaultArgonParallelism), "Argon2id parallelism")

	fs.Usage = func() {
		w := fs.Output()
		fmt.Fprint(w, `Usage: arkfile-backup-key keygen --out PATH [FLAGS]

Generate a hybrid ML-KEM-1024 + ECDH P-384 public recipient.json file.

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
        Note: there is intentionally no --password <value> flag because CLI arguments
        leak in process listings (/proc/<pid>/cmdline) and shell history.

FLAGS:
`)
		fs.PrintDefaults()
		fmt.Fprint(w, `
EXAMPLES:
    arkfile-backup-key keygen --out ./recipient.json
    arkfile-backup-key keygen --dice --out /media/amnesia/USB/recipient.json
`)
	}

	if err := fs.Parse(args); err != nil {
		return err
	}
	if *outPath == "" {
		return fmt.Errorf("--out is required")
	}

	cfg, err := sysbackup.RunKeygenCeremony(sysbackup.KeygenCeremonyOptions{
		OutputPath:          *outPath,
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

	fmt.Println()
	fmt.Printf("[OK] Public recipient file written to %s\n", *outPath)
	fmt.Printf("     Short fingerprint: %s\n", cfg.ShortFingerprint)
	fmt.Printf("     Copy ONLY %s to /etc/arkfile-backup/recipient.json on the server.\n", *outPath)
	fmt.Println("     Confirm 'sudo arkfile-admin backup status' displays the exact same short fingerprint.")
	return nil
}

func runDecrypt(args []string) error {
	fs := flag.NewFlagSet("decrypt", flag.ExitOnError)
	inPath := fs.String("in", "", "Input .arksysbackup file path (required)")
	outDir := fs.String("out", "", "Output directory for extracted bundle (required; must be new or empty)")
	passwordStdin := fs.Bool("password-stdin", false, "Read backup passphrase from stdin (non-interactive automation only)")
	jsonOut := fs.Bool("json", false, "Emit JSON summary on stdout")

	fs.Usage = func() {
		fmt.Fprint(fs.Output(), `Usage: arkfile-backup-key decrypt --in FILE.arksysbackup --out DIR [FLAGS]

Decrypt, authenticate, and extract a .arksysbackup archive into a new or empty directory.
By default (when --password-stdin is omitted), prompts interactively on the terminal
with echo disabled so the passphrase is never shown on screen or saved in shell history.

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
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(map[string]interface{}{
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
	fmt.Printf("     rqlite Raft index: %d\n", manifest.RqliteRaftIndex)
	fmt.Printf("     SQLite size:       %d bytes\n", manifest.SQLiteSizeBytes)
	fmt.Printf("     Files verified:    %d\n", len(manifest.Files))
	return nil
}

func runVerify(args []string) error {
	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	inPath := fs.String("in", "", "Input .arksysbackup file path (required)")
	passwordStdin := fs.Bool("password-stdin", false, "Read backup passphrase from stdin (non-interactive automation only)")
	jsonOut := fs.Bool("json", false, "Emit JSON summary on stdout")

	fs.Usage = func() {
		fmt.Fprint(fs.Output(), `Usage: arkfile-backup-key verify --in FILE.arksysbackup [FLAGS]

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
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(map[string]interface{}{
			"status":   "verified",
			"header":   hdr,
			"manifest": manifest,
		})
	}

	fmt.Printf("[OK] Backup archive verified (no plaintext written to disk)\n")
	fmt.Printf("     Domain:            %s\n", manifest.ArkfileDomain)
	fmt.Printf("     Created (UTC):     %s\n", manifest.CreatedAtUTC)
	fmt.Printf("     Short fingerprint: %s\n", hdr.ShortFingerprint)
	fmt.Printf("     rqlite Raft index: %d\n", manifest.RqliteRaftIndex)
	fmt.Printf("     SQLite SHA-256:    %s (%d bytes)\n", manifest.SQLiteSHA256Hex, manifest.SQLiteSizeBytes)
	fmt.Printf("     Files verified:    %d\n", len(manifest.Files))
	fmt.Printf("     Users / Files:     %d / %d\n", manifest.RowCounts.Users, manifest.RowCounts.FileMetadata)
	return nil
}

func runInspect(args []string) error {
	fs := flag.NewFlagSet("inspect", flag.ExitOnError)
	inPath := fs.String("in", "", "Input .arksysbackup file path (required)")
	jsonOut := fs.Bool("json", false, "Emit JSON output")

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
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(info)
	}

	fmt.Printf("Archive format version: %d\n", info.FormatVersion)
	fmt.Printf("Cipher suite:           %s (id=%d)\n", info.Suite, info.SuiteID)
	fmt.Printf("Short fingerprint:      %s\n", info.ShortFingerprint)
	fmt.Printf("Recipient SHA-256:      %s\n", info.FingerprintHex)
	fmt.Printf("Chunk plaintext size:   %d bytes\n", info.ChunkPlaintextSize)
	fmt.Printf("KDF Argon2id:           m=%d KiB, t=%d, p=%d\n", info.KDF.MemoryKiB, info.KDF.TimeCost, info.KDF.Parallelism)
	return nil
}
