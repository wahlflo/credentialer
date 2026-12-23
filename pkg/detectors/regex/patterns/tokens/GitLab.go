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

func GitLabRunnerAuthenticationToken() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("GitLab - Runner Authentication Token", interfaces.FindingPriorityHigh)
	pattern.AddKeywords("glrt-")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile("glrt-[0-9a-zA-Z_-]{20,}"), 0)
	return pattern
}

func GitLabRunnerRegistrationToken() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("GitLab - Runner Registration Token", interfaces.FindingPriorityHigh)
	pattern.AddKeywords("GR1348941")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile("GR1348941[0-9a-zA-Z_-]{20,}"), 0)
	return pattern
}

func GitLabDeployToken() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("GitLab - Deploy Token", interfaces.FindingPriorityHigh)
	pattern.AddKeywords("gldt-")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile("gldt-[0-9a-zA-Z_-]{20,}"), 0)
	return pattern
}

func GitLabFeedToken() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("GitLab - Feed Token", interfaces.FindingPriorityHigh)
	pattern.AddKeywords("glft-")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile("glft-[0-9a-zA-Z_-]{20,}"), 0)
	return pattern
}

func GitLabScimOAuthToken() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("GitLab - SCIM OAuth Token", interfaces.FindingPriorityHigh)
	pattern.AddKeywords("glsoat-")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile("glsoat-[0-9a-zA-Z_-]{20,}"), 0)
	return pattern
}

func GitLabPipelineTriggerToken() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("GitLab - Pipeline Trigger Token", interfaces.FindingPriorityHigh)
	pattern.AddKeywords("glptt-")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile("glptt-[0-9a-f]{40}"), 0)
	return pattern
}

func GitLabCiBuildToken() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("GitLab - CI Build Token", interfaces.FindingPriorityHigh)
	pattern.AddKeywords("glcbt-")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile("glcbt-[0-9a-fA-F]{1,5}_[0-9a-zA-Z_-]{20,}"), 0)
	return pattern
}
