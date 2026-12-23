package tokens

import (
	"regexp"

	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"
	"github.com/wahlflo/credentialer/pkg/interfaces"
)

func HuggingFaceAccessToken() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("Hugging Face - Access Token", interfaces.FindingPriorityHigh)
	pattern.AddKeywords("hf_")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile("hf_[a-zA-Z0-9]{34}"), 0)
	return pattern
}
