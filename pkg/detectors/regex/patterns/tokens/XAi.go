package tokens

import (
	"regexp"

	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"
	"github.com/wahlflo/credentialer/pkg/interfaces"
)

// XAiApiKey detects tokens of the format `xai-[0-9a-zA-Z_]{80}`.
func XAiApiKey() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("xAI - API Key", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	pattern.AddKeywords("xai-")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile(`xai-[0-9a-zA-Z_]{80}`), 0)
	return pattern
}
