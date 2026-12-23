package tokens

import (
	"regexp"

	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"
	"github.com/wahlflo/credentialer/pkg/interfaces"
)

// LangfuseSecretKey detects tokens of the format `sk-lf-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`.
func LangfuseSecretKey() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("Langfuse - Secret Key", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	pattern.AddKeywords("sk-lf-")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile(`sk-lf-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`), 0)
	return pattern
}

// LangfusePublicKey detects tokens of the format `pk-lf-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`.
// The public key is not secret on its own but is used together with the secret key.
func LangfusePublicKey() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("Langfuse - Public Key", interfaces.FindingSeverityLow, interfaces.FindingConfidenceHigh)
	pattern.AddKeywords("pk-lf-")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile(`pk-lf-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`), 0)
	return pattern
}
