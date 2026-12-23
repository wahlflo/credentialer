package tokens

import (
	"regexp"

	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"
	"github.com/wahlflo/credentialer/pkg/interfaces"
)

func SupabaseAccessToken() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("Supabase - Access Token", interfaces.FindingPriorityHigh)
	pattern.AddKeywords("sbp_")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile("sbp_[a-f0-9]{40}"), 0)
	return pattern
}
