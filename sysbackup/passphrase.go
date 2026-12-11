package sysbackup

import (
	"errors"
	"fmt"
	"strings"
)

const (
	// MinRandomPasswordLength is the minimum byte length for non-diceware random backup passwords.
	MinRandomPasswordLength = 32
	// MaxCreationPassphraseLength is the maximum byte length accepted when creating a backup key.
	MaxCreationPassphraseLength = 256
	// MaxDecryptionPassphraseLength bounds memory allocation during archive decryption without enforcing creation policy.
	MaxDecryptionPassphraseLength = 1024
	// MinRandomDistinctChars is the minimum number of distinct bytes required in a 32+ char random password.
	MinRandomDistinctChars = 16
	// MinDicewareTotalLength is the minimum total length across a 12+ word diceware passphrase.
	MinDicewareTotalLength = 35
	// maxIdenticalRunLength is the longest permitted run of identical consecutive characters in a random password.
	maxIdenticalRunLength = 4
)

// PassphraseKind identifies which creation policy branch accepted a backup passphrase.
type PassphraseKind string

const (
	PassphraseKindDiceware PassphraseKind = "diceware"
	PassphraseKindRandom   PassphraseKind = "random"
)

// ErrCustomWordlistRequired indicates a 12+ word alphabetic passphrase contains words outside the EFF Large Wordlist.
var ErrCustomWordlistRequired = errors.New("passphrase words are not all in the EFF Large Wordlist; ordinary English sentences have low entropy (use --dice, EFF Large Wordlist words, or --allow-custom-wordlist if genuinely using another diceware list)")

// PassphrasePolicyOptions configures local-only creation validation for backup passphrases.
type PassphrasePolicyOptions struct {
	AllowCustomWordlist bool
}

// ValidateCreationPassphrase validates a backup passphrase strictly locally during keygen or init.
// It must never be called during decrypt or verify so future policy updates cannot lock out existing archives.
func ValidateCreationPassphrase(passphrase []byte, opts PassphrasePolicyOptions) (PassphraseKind, error) {
	if len(passphrase) == 0 {
		return "", errors.New("backup passphrase cannot be empty")
	}
	if len(passphrase) > MaxCreationPassphraseLength {
		return "", fmt.Errorf("backup passphrase exceeds maximum length of %d bytes (got %d)", MaxCreationPassphraseLength, len(passphrase))
	}
	for _, b := range passphrase {
		if b < 0x20 || b == 0x7f {
			return "", errors.New("backup passphrase must not contain control characters")
		}
	}

	// First check whether the input is structured as a multi-word Diceware passphrase
	// delimited uniformly by single ASCII spaces or single hyphens.
	if kind, diceErr, matchedShape := checkDicewareShape(string(passphrase), opts); matchedShape {
		if diceErr == nil {
			return kind, nil
		}
		// If it fails Diceware solely because of non-EFF words, check whether it happens
		// to qualify under the 32+ char 4-class random password rule before returning ErrCustomWordlistRequired.
		if checkRandomPassword(passphrase) == nil {
			return PassphraseKindRandom, nil
		}
		return "", diceErr
	}

	if err := checkRandomPassword(passphrase); err == nil {
		return PassphraseKindRandom, nil
	} else {
		return "", fmt.Errorf("backup passphrase does not meet strength requirements: supply either (a) %d+ EFF Large Wordlist words with at least %d distinct words (roll physical dice with --dice) or (b) a %d+ character random password containing uppercase, lowercase, digits, symbols, and at least %d distinct characters (%v)",
			MinDicewareWordCount, MinDicewareDistinctWords, MinRandomPasswordLength, MinRandomDistinctChars, err)
	}
}

func checkDicewareShape(s string, opts PassphrasePolicyOptions) (PassphraseKind, error, bool) {
	var delim string
	hasSpace := strings.Contains(s, " ")
	hasHyphen := strings.Contains(s, "-")

	switch {
	case hasSpace:
		delim = " "
	case hasHyphen:
		delim = "-"
	default:
		return "", nil, false
	}

	parts := strings.Split(s, delim)
	if len(parts) < MinDicewareWordCount {
		return "", nil, false
	}

	// Only treat as a word-based passphrase candidate when every segment is non-empty ASCII letters/hyphens.
	distinct := make(map[string]struct{}, len(parts))
	allEFF := true
	allAlphabetic := true
	for _, part := range parts {
		if part == "" {
			return "", fmt.Errorf("diceware passphrase must not have leading, trailing, or consecutive %q delimiters", delim), true
		}
		if !IsEFFLargeWord(part) {
			allEFF = false
		}
		if !isASCIIWordToken(part) {
			allAlphabetic = false
		}
		distinct[strings.ToLower(part)] = struct{}{}
	}

	if !allEFF && !allAlphabetic {
		// Contains digits/symbols in segments -- evaluate as a random password instead.
		return "", nil, false
	}

	if len(distinct) < MinDicewareDistinctWords {
		return "", fmt.Errorf("diceware passphrase requires at least %d distinct words (got %d distinct across %d words)", MinDicewareDistinctWords, len(distinct), len(parts)), true
	}
	if len(s) < MinDicewareTotalLength {
		return "", fmt.Errorf("diceware passphrase must be at least %d characters total (got %d)", MinDicewareTotalLength, len(s)), true
	}

	if allEFF {
		return PassphraseKindDiceware, nil, true
	}
	if opts.AllowCustomWordlist {
		return PassphraseKindDiceware, nil, true
	}
	return "", ErrCustomWordlistRequired, true
}

func isASCIIWordToken(s string) bool {
	if len(s) < 2 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isLower := c >= 'a' && c <= 'z'
		isUpper := c >= 'A' && c <= 'Z'
		isInternalHyphen := c == '-' && i > 0 && i < len(s)-1
		if !isLower && !isUpper && !isInternalHyphen {
			return false
		}
	}
	return true
}

func checkRandomPassword(pw []byte) error {
	if len(pw) < MinRandomPasswordLength {
		return fmt.Errorf("length is %d characters (need %d+)", len(pw), MinRandomPasswordLength)
	}

	var hasUpper, hasLower, hasDigit, hasSymbol bool
	var distinct [256]bool
	distinctCount := 0
	runLen := 0
	var prev byte

	for i, b := range pw {
		switch {
		case b >= 'A' && b <= 'Z':
			hasUpper = true
		case b >= 'a' && b <= 'z':
			hasLower = true
		case b >= '0' && b <= '9':
			hasDigit = true
		case b >= 0x20 && b <= 0x7e:
			hasSymbol = true
		default:
			return errors.New("random password must use printable ASCII characters")
		}

		if !distinct[b] {
			distinct[b] = true
			distinctCount++
		}

		if i == 0 || b != prev {
			prev = b
			runLen = 1
		} else {
			runLen++
			if runLen > maxIdenticalRunLength {
				return fmt.Errorf("contains %d identical consecutive characters", runLen)
			}
		}
	}

	var missing []string
	if !hasUpper {
		missing = append(missing, "uppercase")
	}
	if !hasLower {
		missing = append(missing, "lowercase")
	}
	if !hasDigit {
		missing = append(missing, "digits")
	}
	if !hasSymbol {
		missing = append(missing, "symbols")
	}
	if len(missing) > 0 {
		return fmt.Errorf("missing character classes: %s", strings.Join(missing, ", "))
	}
	if distinctCount < MinRandomDistinctChars {
		return fmt.Errorf("only %d distinct characters (need %d+)", distinctCount, MinRandomDistinctChars)
	}
	return nil
}

// ValidateDecryptionPassphrase performs minimal sanity checks for decryption/verification without enforcing creation policy.
func ValidateDecryptionPassphrase(passphrase []byte) error {
	if len(passphrase) == 0 {
		return errors.New("backup passphrase cannot be empty")
	}
	if len(passphrase) > MaxDecryptionPassphraseLength {
		return fmt.Errorf("backup passphrase exceeds %d bytes", MaxDecryptionPassphraseLength)
	}
	return nil
}
