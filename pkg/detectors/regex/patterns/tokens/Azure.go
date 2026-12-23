package tokens

import (
	"regexp"

	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"
	"github.com/wahlflo/credentialer/pkg/interfaces"
)

func AzureStorageAccountKey() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("Azure - Storage Account Key", interfaces.FindingPriorityHigh)
	pattern.AddKeywords("accountkey=")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile("AccountName=[a-z0-9]{3,24};AccountKey=[A-Za-z0-9+/]{86}=="), 0)
	return pattern
}

func AzureEntraIdClientSecret() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("Azure - Entra ID (Azure AD) Client Secret", interfaces.FindingPriorityHigh)
	pattern.AddKeywords("q~")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile("[a-zA-Z0-9_~.-]{3}[0-9]Q~[a-zA-Z0-9_~.-]{31,34}"), 0)
	return pattern
}
