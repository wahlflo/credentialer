package tokens

import (
	"regexp"

	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"
	"github.com/wahlflo/credentialer/pkg/interfaces"
)

func GrafanaServiceAccountToken() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("Grafana - Service Account Token", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	pattern.AddKeywords("glsa_")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile("glsa_[a-zA-Z0-9]{32}_[a-fA-F0-9]{8}"), 0)
	return pattern
}

func GrafanaCloudToken() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("Grafana Cloud - API Token", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	pattern.AddKeywords("glc_")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile("glc_[a-zA-Z0-9+/]{32,}={0,2}"), 0)
	return pattern
}
