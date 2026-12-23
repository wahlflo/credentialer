package tokens

import (
	"regexp"

	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"
	"github.com/wahlflo/credentialer/pkg/interfaces"
)

func DockerHubAccessToken() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("Docker Hub - Access Token", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	pattern.AddKeywords("dckr_pat_", "dckr_oat_")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile("dckr_(?:pat|oat)_[a-zA-Z0-9_-]{27,}"), 0)
	return pattern
}
