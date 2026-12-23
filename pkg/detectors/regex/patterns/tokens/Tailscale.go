package tokens

import (
	"regexp"

	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"
	"github.com/wahlflo/credentialer/pkg/interfaces"
)

// TailscaleKey detects tokens of the format `tskey-[a-z]+-[0-9A-Za-z_]{6,}-[0-9A-Za-z_]{20,}`.
func TailscaleKey() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("Tailscale - API / Auth Key", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	pattern.AddKeywords("tskey-")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile(`tskey-[a-z]+-[0-9A-Za-z_]{6,}-[0-9A-Za-z_]{20,}`), 0)
	return pattern
}
