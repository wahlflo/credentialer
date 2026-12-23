package tokens

import (
	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"
	"github.com/wahlflo/credentialer/pkg/interfaces"
	"regexp"
)

func GitLabPersonalAccessToken() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("GitLab - Personal Access Tokens", interfaces.FindingPriorityHigh)
	pattern.AddKeywords("glpat-")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile("glpat-[a-zA-Z0-9\\-]{20}"), 0)
	return pattern
}

func GitLabJobToken() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("GitLab - CI/CD Job Token", interfaces.FindingPriorityHigh)
	pattern.AddKeywords("gljob-")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile("gljob-[a-zA-Z0-9\\-]{20}"), 0)
	return pattern
}
