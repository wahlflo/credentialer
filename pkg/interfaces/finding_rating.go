package interfaces

import (
	"errors"
	"strings"
)

// FindingSeverity states how critical a finding is, assuming that it is a true positive.
type FindingSeverity int

// FindingConfidence states how certain it is that a finding is a true positive. Patterns which match
// a unique structure (fixed prefix, checksum, key headers) have a high confidence, generic patterns
// which easily produce false positives have a low confidence.
type FindingConfidence int

const (
	FindingSeverityLow FindingSeverity = iota + 1
	FindingSeverityMedium
	FindingSeverityHigh
)

const (
	FindingConfidenceLow FindingConfidence = iota + 1
	FindingConfidenceMedium
	FindingConfidenceHigh
)

var ErrInvalidLevel = errors.New("invalid level, supported levels are low, medium and high")

var levelNames = [...]string{"", "low", "medium", "high"}

func (s FindingSeverity) ToString() string {
	return levelToString(int(s))
}

func (c FindingConfidence) ToString() string {
	return levelToString(int(c))
}

func levelToString(level int) string {
	if level < 1 || level >= len(levelNames) {
		panic(errors.New("given level is not supported"))
	}
	return levelNames[level]
}

// ParseFindingSeverity parses the levels low, medium and high (case-insensitive).
func ParseFindingSeverity(value string) (FindingSeverity, error) {
	level, err := parseLevel(value)
	return FindingSeverity(level), err
}

// ParseFindingConfidence parses the levels low, medium and high (case-insensitive).
func ParseFindingConfidence(value string) (FindingConfidence, error) {
	level, err := parseLevel(value)
	return FindingConfidence(level), err
}

func parseLevel(value string) (int, error) {
	normalized := strings.ToLower(strings.TrimSpace(value))
	for level := 1; level < len(levelNames); level++ {
		if levelNames[level] == normalized {
			return level, nil
		}
	}
	return 0, ErrInvalidLevel
}
