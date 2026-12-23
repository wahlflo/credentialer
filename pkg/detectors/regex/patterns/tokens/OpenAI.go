package tokens

import (
	"regexp"

	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"
	"github.com/wahlflo/credentialer/pkg/interfaces"
)

func OpenAiProjectApiKey() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("OpenAI - API Key", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	pattern.AddKeywords("sk-proj-", "sk-svcacct-", "sk-admin-")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile("sk-(?:proj|svcacct|admin)-[a-zA-Z0-9_-]{40,}"), 0)
	return pattern
}

func OpenAiLegacyApiKey() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("OpenAI - API Key", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	pattern.AddKeywords("t3blbkfj")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile("sk-[a-zA-Z0-9]{20}T3BlbkFJ[a-zA-Z0-9]{20}"), 0)
	return pattern
}
