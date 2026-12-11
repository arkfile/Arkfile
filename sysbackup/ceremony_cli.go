package sysbackup

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/arkfile/Arkfile/cli/secureinput"
)

const (
	// InteractivePassphraseTimeout allows plenty of time to transcribe or type a 12+ word diceware passphrase from paper.
	InteractivePassphraseTimeout = 5 * time.Minute
	// StdinPassphraseTimeout bounds non-interactive pipe reads.
	StdinPassphraseTimeout = 30 * time.Second
)

// ReadBackupPassphrase reads a backup passphrase from stdin (when fromStdin is true) or the controlling TTY with echo disabled,
// copies it into a locked memory buffer, and returns a cleanup callback that zeroes and releases the buffer.
func ReadBackupPassphrase(prompt string, fromStdin bool) ([]byte, func(), error) {
	HardenProcessMemory()

	var raw []byte
	var err error
	if fromStdin {
		raw, err = secureinput.ReadPasswordFromStdin(StdinPassphraseTimeout)
	} else {
		raw, err = secureinput.ReadPassword(prompt, InteractivePassphraseTimeout)
	}
	if err != nil {
		return nil, func() {}, err
	}
	defer ZeroBytes(raw)

	locked, release := AllocLockedBuffer(len(raw))
	copy(locked, raw)
	return locked, release, nil
}

// KeygenCeremonyOptions configures an offline keygen or on-host init ceremony.
type KeygenCeremonyOptions struct {
	OutputPath          string
	FileMode            os.FileMode
	ForceOverwrite      bool
	DiceMode            bool
	DiceWordCount       int
	DiceRollsCSV        string
	PasswordStdin       bool
	AllowCustomWordlist bool
	KDF                 KDFParams
	Out                 io.Writer
}

// RunKeygenCeremony executes the backup key generation ceremony, validates local passphrase strength,
// writes the public recipient.json, and runs a mandatory encrypt+decrypt recovery self-test before returning.
func RunKeygenCeremony(opts KeygenCeremonyOptions) (*RecipientConfig, error) {
	HardenProcessMemory()

	if opts.OutputPath == "" {
		return nil, errors.New("output recipient file path is required")
	}
	out := opts.Out
	if out == nil {
		out = os.Stdout
	}
	perm := opts.FileMode
	if perm == 0 {
		perm = 0600
	}
	kdf := opts.KDF
	if kdf.MemoryKiB == 0 && kdf.TimeCost == 0 && kdf.Parallelism == 0 {
		kdf = DefaultKDFParams()
	}
	if err := kdf.Validate(); err != nil {
		return nil, err
	}

	if !opts.ForceOverwrite {
		if _, err := os.Stat(opts.OutputPath); err == nil {
			return nil, fmt.Errorf("recipient file already exists at %s (pass --force to overwrite)", opts.OutputPath)
		}
	}

	var passphrase []byte
	var releasePassphrase func()
	interactiveReentry := false

	if opts.DiceMode {
		wordCount := opts.DiceWordCount
		if wordCount <= 0 {
			wordCount = MinDicewareWordCount
		}
		if wordCount < MinDicewareWordCount || wordCount > MaxDicewareWordCount {
			return nil, fmt.Errorf("dice word count must be between %d and %d", MinDicewareWordCount, MaxDicewareWordCount)
		}

		var rolls []string
		if strings.TrimSpace(opts.DiceRollsCSV) != "" {
			for _, part := range strings.Split(opts.DiceRollsCSV, ",") {
				rolls = append(rolls, strings.TrimSpace(part))
			}
		} else {
			interactiveReentry = true
			fmt.Fprintf(out, "Physical Diceware Key Ceremony (%d words, %d five-dice rolls)\n", wordCount, wordCount)
			fmt.Fprintln(out, "Roll 5 physical six-sided dice for each word and enter the 5 digits (1-6).")
			rolls = make([]string, 0, wordCount)
			for len(rolls) < wordCount {
				prompt := fmt.Sprintf("  Word %d/%d (5 digits 1-6): ", len(rolls)+1, wordCount)
				line, err := secureinput.ReadLine(prompt, InteractivePassphraseTimeout)
				if err != nil {
					return nil, err
				}
				roll := strings.TrimSpace(line)
				word, werr := WordForDiceRoll(roll)
				if werr != nil {
					fmt.Fprintf(out, "  [!] %v\n", werr)
					continue
				}
				rolls = append(rolls, roll)
				fmt.Fprintf(out, "    -> word %d: %s\n", len(rolls), word)
			}
		}

		joined, _, err := WordsForDiceRolls(rolls)
		if err != nil {
			return nil, err
		}
		rawBytes := []byte(joined)
		passphrase, releasePassphrase = AllocLockedBuffer(len(rawBytes))
		copy(passphrase, rawBytes)
		ZeroBytes(rawBytes)
		defer releasePassphrase()

		if interactiveReentry {
			fmt.Fprintln(out)
			fmt.Fprintln(out, "Write down this exact backup passphrase on paper/metal (single spaces between words):")
			fmt.Fprintf(out, "\n    %s\n\n", string(passphrase))
		}
	} else {
		var err error
		passphrase, releasePassphrase, err = ReadBackupPassphrase(
			"Enter backup passphrase (12+ EFF diceware words or 32+ char random password): ",
			opts.PasswordStdin,
		)
		if err != nil {
			return nil, err
		}
		defer releasePassphrase()
		interactiveReentry = !opts.PasswordStdin
	}

	if _, err := ValidateCreationPassphrase(passphrase, PassphrasePolicyOptions{
		AllowCustomWordlist: opts.AllowCustomWordlist,
	}); err != nil {
		return nil, err
	}

	fmt.Fprintln(out, "Deriving hybrid ML-KEM-1024 + ECDH P-384 backup keypair with Argon2id...")
	priv, err := GenerateRecipient(passphrase, kdf)
	if err != nil {
		return nil, err
	}
	pub := priv.Public
	priv.Zero()

	fmt.Fprintf(out, "Recipient short fingerprint: %s\n", pub.ShortFingerprint)
	fmt.Fprintf(out, "Recipient SHA-256:           %s\n", pub.FingerprintHex)

	verifyPassphrase := passphrase
	var releaseVerify func()
	if interactiveReentry {
		fmt.Fprintln(out)
		fmt.Fprintln(out, "Record the short fingerprint next to your passphrase, then re-enter the passphrase")
		fmt.Fprintln(out, "from your saved record to verify deterministic key recovery before writing recipient.json.")

		matched := false
		for attempt := 1; attempt <= 3; attempt++ {
			cand, relCand, rerr := ReadBackupPassphrase(
				fmt.Sprintf("Verify backup passphrase (attempt %d/3): ", attempt),
				false,
			)
			if rerr != nil {
				return nil, rerr
			}
			if bytes.Equal(cand, passphrase) {
				verifyPassphrase = cand
				releaseVerify = relCand
				matched = true
				break
			}
			relCand()
			fmt.Fprintln(out, "  [!] Passphrase did not match. Check spacing and spelling on your written record.")
		}
		if !matched {
			return nil, errors.New("passphrase verification failed after 3 attempts; recipient file was NOT written")
		}
		defer releaseVerify()
	}

	// Wipe original passphrase buffer before running self-test from verifyPassphrase when distinct.
	if interactiveReentry {
		ZeroBytes(passphrase)
	}

	fmt.Fprintln(out, "Running hybrid ML-KEM-1024 + P-384 encrypt/decrypt ceremony self-test...")
	if err := RunCeremonySelfTest(verifyPassphrase, &pub); err != nil {
		return nil, fmt.Errorf("ceremony self-test failed: %w", err)
	}

	if err := WriteRecipientFile(opts.OutputPath, &pub, perm); err != nil {
		return nil, err
	}

	// Reload from disk to confirm the persisted file parses and matches the fingerprint.
	reloaded, err := LoadRecipientFile(opts.OutputPath)
	if err != nil {
		_ = os.Remove(opts.OutputPath)
		return nil, fmt.Errorf("persisted recipient file verification failed: %w", err)
	}
	return reloaded, nil
}
