package sysbackup

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"fmt"
	"strings"
)

const (
	// EFFLargeWordlistSHA256 is the pinned SHA-256 digest of the official 7,776-word EFF Large Wordlist.
	EFFLargeWordlistSHA256 = "addd35536511597a02fa0a9ff1e5284677b8883b83e986e43f15a3db996b903e"
	// EFFLargeWordlistCount is the exact number of 5-dice entries (6^5) in the EFF Large Wordlist.
	EFFLargeWordlistCount = 7776
	// MinDicewareWordCount is the minimum and default number of diceware words required for backup passphrases.
	MinDicewareWordCount = 12
	// MinDicewareDistinctWords is the minimum number of distinct words required in a diceware passphrase.
	MinDicewareDistinctWords = 8
	// MaxDicewareWordCount is the maximum number of diceware words supported by --words (~258.5 bits, saturating 256-bit HKDF-SHA256).
	MaxDicewareWordCount = 20
	// DicePerWord is the number of 6-sided dice rolled per EFF Large Wordlist lookup.
	DicePerWord = 5
)

//go:embed eff_large_wordlist.txt
var embeddedEFFWordlist []byte

var (
	diceRollToWord map[string]string
	effWordSet     map[string]struct{}
)

func init() {
	sum := sha256.Sum256(embeddedEFFWordlist)
	actualHex := hex.EncodeToString(sum[:])
	if actualHex != EFFLargeWordlistSHA256 {
		panic(fmt.Sprintf("FATAL: embedded EFF Large Wordlist SHA-256 mismatch: expected %s, got %s", EFFLargeWordlistSHA256, actualHex))
	}

	rolls := make(map[string]string, EFFLargeWordlistCount)
	words := make(map[string]struct{}, EFFLargeWordlistCount)

	lines := strings.Split(strings.TrimSpace(string(embeddedEFFWordlist)), "\n")
	if len(lines) != EFFLargeWordlistCount {
		panic(fmt.Sprintf("FATAL: embedded EFF Large Wordlist has %d lines, expected %d", len(lines), EFFLargeWordlistCount))
	}

	for lineNum, raw := range lines {
		line := strings.TrimRight(raw, "\r")
		parts := strings.Split(line, "\t")
		if len(parts) != 2 {
			panic(fmt.Sprintf("FATAL: invalid EFF wordlist entry on line %d", lineNum+1))
		}
		roll, word := parts[0], parts[1]
		if !isValidFiveDiceRoll(roll) || word == "" {
			panic(fmt.Sprintf("FATAL: malformed EFF wordlist roll/word on line %d", lineNum+1))
		}
		if _, exists := rolls[roll]; exists {
			panic(fmt.Sprintf("FATAL: duplicate EFF wordlist roll %s on line %d", roll, lineNum+1))
		}
		rolls[roll] = word
		words[word] = struct{}{}
	}

	diceRollToWord = rolls
	effWordSet = words
}

func isValidFiveDiceRoll(roll string) bool {
	if len(roll) != DicePerWord {
		return false
	}
	for i := 0; i < len(roll); i++ {
		if roll[i] < '1' || roll[i] > '6' {
			return false
		}
	}
	return true
}

// WordForDiceRoll maps a 5-digit dice roll ("11111".."66666") to its EFF Large Wordlist entry.
func WordForDiceRoll(roll string) (string, error) {
	cleaned := strings.TrimSpace(roll)
	if !isValidFiveDiceRoll(cleaned) {
		return "", fmt.Errorf("invalid dice roll %q: expected exactly %d digits from 1 to 6 (for example 42156)", roll, DicePerWord)
	}
	word, ok := diceRollToWord[cleaned]
	if !ok {
		return "", fmt.Errorf("dice roll %q not found in EFF Large Wordlist", cleaned)
	}
	return word, nil
}

// WordsForDiceRolls converts 12..20 five-dice rolls into their EFF words and canonical space-joined passphrase.
func WordsForDiceRolls(rolls []string) (string, []string, error) {
	if len(rolls) < MinDicewareWordCount {
		return "", nil, fmt.Errorf("at least %d five-dice rolls are required (got %d)", MinDicewareWordCount, len(rolls))
	}
	if len(rolls) > MaxDicewareWordCount {
		return "", nil, fmt.Errorf("at most %d five-dice rolls are supported (got %d)", MaxDicewareWordCount, len(rolls))
	}
	words := make([]string, 0, len(rolls))
	seen := make(map[string]struct{}, len(rolls))
	for idx, r := range rolls {
		word, err := WordForDiceRoll(r)
		if err != nil {
			return "", nil, fmt.Errorf("roll %d: %w", idx+1, err)
		}
		words = append(words, word)
		seen[word] = struct{}{}
	}
	if len(seen) < MinDicewareDistinctWords {
		return "", nil, fmt.Errorf("diceware passphrase must contain at least %d distinct words (got %d distinct across %d rolls)", MinDicewareDistinctWords, len(seen), len(rolls))
	}
	return strings.Join(words, " "), words, nil
}

// IsEFFLargeWord reports whether word (case-insensitive ASCII) appears in the EFF Large Wordlist.
func IsEFFLargeWord(word string) bool {
	_, ok := effWordSet[strings.ToLower(word)]
	return ok
}
