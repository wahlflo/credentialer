package tokens

import (
	"regexp"

	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"
	"github.com/wahlflo/credentialer/pkg/interfaces"
)

func AtlassianApiToken() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("Atlassian - API Token", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	pattern.AddKeywords("atat")
	// Atlassian identifies API tokens by the prefix "ATAT" and treats tokens as opaque strings of
	// variable length, so only a minimum length is required (current tokens have ~190 characters).
	// See https://docs.atlassian.com/atlassian-bamboo/11.0.7/com/atlassian/bamboo/repository/configuration/BitbucketCloudApiTokenUtils.html
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile("ATAT[a-zA-Z0-9_=-]{50,}"), 0)
	return pattern
}
