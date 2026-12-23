package tokens

import (
	"regexp"

	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"
	"github.com/wahlflo/credentialer/pkg/interfaces"
)

func HashiCorpVaultServiceToken() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("HashiCorp Vault - Service Token", interfaces.FindingPriorityHigh)
	pattern.AddKeywords("hvs.")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile("hvs\\.[a-zA-Z0-9_-]{24,}"), 0)
	return pattern
}

func HashiCorpVaultBatchToken() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("HashiCorp Vault - Batch Token", interfaces.FindingPriorityHigh)
	pattern.AddKeywords("hvb.")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile("hvb\\.[a-zA-Z0-9_-]{24,}"), 0)
	return pattern
}
