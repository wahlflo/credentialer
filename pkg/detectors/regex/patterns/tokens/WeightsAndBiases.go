package tokens

import (
	"regexp"

	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"
	"github.com/wahlflo/credentialer/pkg/interfaces"
)

// WeightsAndBiasesApiKey detects tokens of the format `wandb_v1_[A-Za-z0-9]{27}_[A-Za-z0-9]{49}`.
func WeightsAndBiasesApiKey() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("Weights & Biases - API Key", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	pattern.AddKeywords("wandb_v1_")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile(`wandb_v1_[A-Za-z0-9]{27}_[A-Za-z0-9]{49}`), 0)
	return pattern
}
