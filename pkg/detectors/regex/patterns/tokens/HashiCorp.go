package tokens

import (
	"regexp"

	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"
	"github.com/wahlflo/credentialer/pkg/interfaces"
)

func HashiCorpVaultServiceToken() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("HashiCorp Vault - Service Token", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	pattern.AddKeywords("hvs.")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile("hvs\\.[a-zA-Z0-9_-]{24,}"), 0)
	return pattern
}

func HashiCorpVaultBatchToken() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("HashiCorp Vault - Batch Token", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	pattern.AddKeywords("hvb.")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile("hvb\\.[a-zA-Z0-9_-]{24,}"), 0)
	return pattern
}

// HashiCorpVaultRecoveryToken detects Vault recovery tokens,
// see https://developer.hashicorp.com/vault/docs/concepts/tokens#token-prefixes
func HashiCorpVaultRecoveryToken() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("HashiCorp Vault - Recovery Token", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	pattern.AddKeywords("hvr.")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile("hvr\\.[a-zA-Z0-9_-]{24,}"), 0)
	return pattern
}

func TerraformCloudApiToken() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("Terraform Cloud / HCP Terraform - API Token", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	pattern.AddKeywords(".atlasv1.")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile("[a-zA-Z0-9]{14}\\.atlasv1\\.[a-zA-Z0-9_=-]{60,70}"), 0)
	return pattern
}
