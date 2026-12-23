package tokens

import (
	"regexp"

	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"
	"github.com/wahlflo/credentialer/pkg/interfaces"
)

// BitbucketAppPassword detects tokens of the format `ATBB[a-zA-Z0-9]{28,}`.
func BitbucketAppPassword() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("Bitbucket - App Password", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	pattern.AddKeywords("ATBB")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile(`ATBB[a-zA-Z0-9]{28,}`), 0)
	return pattern
}

// BitbucketDataCenterHttpAccessToken detects tokens of the format `BBDC-[A-Za-z0-9+/@_-]{40,50}`.
func BitbucketDataCenterHttpAccessToken() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("Bitbucket Data Center - HTTP Access Token", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	pattern.AddKeywords("BBDC-")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile(`BBDC-[A-Za-z0-9+/@_-]{40,50}`), 0)
	return pattern
}
