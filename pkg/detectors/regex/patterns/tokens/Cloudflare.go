package tokens

import (
	"regexp"

	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"
	"github.com/wahlflo/credentialer/pkg/interfaces"
)

// CloudflareGlobalApiKey detects tokens of the format `cfk_[a-zA-Z0-9]{40}[a-f0-9]{8}`.
func CloudflareGlobalApiKey() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("Cloudflare - Global API Key", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	pattern.AddKeywords("cfk_")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile(`cfk_[a-zA-Z0-9]{40}[a-f0-9]{8}`), 0)
	return pattern
}
