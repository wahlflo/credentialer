package tokens

import (
	"regexp"

	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"
	"github.com/wahlflo/credentialer/pkg/interfaces"
)

// OpenRouterApiKey detects tokens of the format `sk-or-v1-[0-9a-f]{64}`.
func OpenRouterApiKey() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("OpenRouter - API Key", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	pattern.AddKeywords("sk-or-v1-")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile(`sk-or-v1-[0-9a-f]{64}`), 0)
	return pattern
}
