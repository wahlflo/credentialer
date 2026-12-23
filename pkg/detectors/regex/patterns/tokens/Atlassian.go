package tokens

import (
	"regexp"

	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"
	"github.com/wahlflo/credentialer/pkg/interfaces"
)

func AtlassianApiToken() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("Atlassian - API Token", interfaces.FindingPriorityHigh)
	pattern.AddKeywords("atatt3")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile("ATATT3[a-zA-Z0-9_=-]{186}"), 0)
	return pattern
}
