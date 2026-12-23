package tokens

import (
	"regexp"

	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"
	"github.com/wahlflo/credentialer/pkg/interfaces"
)

func AnthropicApiKey() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("Anthropic - API Key", interfaces.FindingPriorityHigh)
	pattern.AddKeywords("sk-ant-api")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile("sk-ant-api03-[a-zA-Z0-9_-]{93}AA"), 0)
	return pattern
}

func AnthropicAdminApiKey() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("Anthropic - Admin API Key", interfaces.FindingPriorityHigh)
	pattern.AddKeywords("sk-ant-admin")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile("sk-ant-admin01-[a-zA-Z0-9_-]{93}AA"), 0)
	return pattern
}
