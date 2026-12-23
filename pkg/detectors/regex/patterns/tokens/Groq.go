package tokens

import (
	"regexp"

	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"
	"github.com/wahlflo/credentialer/pkg/interfaces"
)

// GroqApiKey detects tokens of the format `gsk_[a-zA-Z0-9]{52}`.
func GroqApiKey() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("Groq - API Key", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	pattern.AddKeywords("gsk_")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile(`gsk_[a-zA-Z0-9]{52}`), 0)
	return pattern
}
