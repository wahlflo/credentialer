package tokens

import (
	"regexp"

	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"
	"github.com/wahlflo/credentialer/pkg/interfaces"
)

// FigmaPersonalAccessToken detects tokens of the format `figp_[a-zA-Z0-9_=-]{40,54}`.
func FigmaPersonalAccessToken() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("Figma - Personal Access Token", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	pattern.AddKeywords("figp_")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile(`figp_[a-zA-Z0-9_=-]{40,54}`), 0)
	return pattern
}
