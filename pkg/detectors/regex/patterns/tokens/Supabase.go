package tokens

import (
	"regexp"

	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"
	"github.com/wahlflo/credentialer/pkg/interfaces"
)

func SupabaseAccessToken() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("Supabase - Access Token", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	pattern.AddKeywords("sbp_")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile("sbp_[a-f0-9]{40}"), 0)
	return pattern
}

// SupabaseSecretKey detects Supabase secret API keys (sb_publishable_ keys are public),
// see https://supabase.com/docs/guides/api/api-keys
func SupabaseSecretKey() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("Supabase - Secret API Key", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	pattern.AddKeywords("sb_secret_")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile("sb_secret_[a-zA-Z0-9_-]{20,}"), 0)
	return pattern
}
