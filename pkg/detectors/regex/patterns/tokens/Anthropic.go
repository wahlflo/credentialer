package tokens

import (
	"regexp"

	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"
	"github.com/wahlflo/credentialer/pkg/interfaces"
)

func AnthropicApiKey() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("Anthropic - API Key", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	pattern.AddKeywords("sk-ant-api")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile("sk-ant-api[0-9]{2}-[a-zA-Z0-9_-]{80,}"), 0)
	return pattern
}

func AnthropicAdminApiKey() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("Anthropic - Admin API Key", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	pattern.AddKeywords("sk-ant-admin")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile("sk-ant-admin[0-9]{2}-[a-zA-Z0-9_-]{80,}"), 0)
	return pattern
}
