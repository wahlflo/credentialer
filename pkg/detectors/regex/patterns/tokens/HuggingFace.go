package tokens

import (
	"regexp"

	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"
	"github.com/wahlflo/credentialer/pkg/interfaces"
)

func HuggingFaceAccessToken() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("Hugging Face - Access Token", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	pattern.AddKeywords("hf_")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile("hf_[a-zA-Z0-9]{34}"), 0)
	// OAuth access tokens, see https://huggingface.co/docs/hub/security-tokens
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile("hf_oauth_[a-zA-Z0-9]{30,}"), 0)
	return pattern
}

// HuggingFaceOrganizationApiToken detects tokens of the format `api_org_[a-zA-Z0-9]{34}`.
// Legacy organization API tokens, see https://huggingface.co/docs/hub/security-tokens
func HuggingFaceOrganizationApiToken() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("Hugging Face - Organization API Token", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	pattern.AddKeywords("api_org_")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile(`api_org_[a-zA-Z0-9]{34}`), 0)
	return pattern
}
