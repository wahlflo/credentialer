package tokens

import (
	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"
	"github.com/wahlflo/credentialer/pkg/interfaces"
	"regexp"
)

func GoogleCloudApiKey() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("Google Cloud - API Key", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	pattern.AddKeywords("aiza")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile("AIza[0-9A-Za-z\\-_]{35}"), 0)
	return pattern
}

func GoogleOAuthClientSecret() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("Google Cloud - OAuth Client Secret", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	pattern.AddKeywords("gocspx-")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile("GOCSPX-[a-zA-Z0-9_-]{28}"), 0)
	return pattern
}

// GoogleOAuthAccessToken detects tokens of the format `ya29\.[a-zA-Z0-9_-]{30,}`.
// OAuth access tokens are short-lived (usually one hour), therefore the severity is medium.
func GoogleOAuthAccessToken() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("Google - OAuth Access Token", interfaces.FindingSeverityMedium, interfaces.FindingConfidenceHigh)
	pattern.AddKeywords("ya29.")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile(`ya29\.[a-zA-Z0-9_-]{30,}`), 0)
	return pattern
}
