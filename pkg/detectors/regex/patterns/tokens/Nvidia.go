package tokens

import (
	"regexp"

	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"
	"github.com/wahlflo/credentialer/pkg/interfaces"
)

// NvidiaApiKey detects tokens of the format `nvapi-[a-zA-Z0-9_-]{64}`.
func NvidiaApiKey() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("NVIDIA - API Key", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	pattern.AddKeywords("nvapi-")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile(`nvapi-[a-zA-Z0-9_-]{64}`), 0)
	return pattern
}
