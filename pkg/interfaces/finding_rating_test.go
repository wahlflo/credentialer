package interfaces

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func Test_levels_to_string(t *testing.T) {
	require.Equal(t, "low", FindingSeverityLow.ToString())
	require.Equal(t, "medium", FindingSeverityMedium.ToString())
	require.Equal(t, "high", FindingSeverityHigh.ToString())
	require.Equal(t, "low", FindingConfidenceLow.ToString())
	require.Equal(t, "medium", FindingConfidenceMedium.ToString())
	require.Equal(t, "high", FindingConfidenceHigh.ToString())
}

func Test_levels_are_ordered(t *testing.T) {
	require.Less(t, FindingSeverityLow, FindingSeverityMedium)
	require.Less(t, FindingSeverityMedium, FindingSeverityHigh)
	require.Less(t, FindingConfidenceLow, FindingConfidenceMedium)
	require.Less(t, FindingConfidenceMedium, FindingConfidenceHigh)
}

func Test_unset_level_to_string_panics(t *testing.T) {
	// a finding without severity / confidence is a programming error
	require.Panics(t, func() { _ = FindingSeverity(0).ToString() })
	require.Panics(t, func() { _ = FindingConfidence(0).ToString() })
	require.Panics(t, func() { _ = FindingSeverity(4).ToString() })
	require.Panics(t, func() { _ = FindingConfidence(-1).ToString() })
}

func Test_parse_levels(t *testing.T) {
	for input, expected := range map[string]FindingSeverity{
		"low": FindingSeverityLow, "medium": FindingSeverityMedium, "high": FindingSeverityHigh,
		"HIGH": FindingSeverityHigh, " Medium ": FindingSeverityMedium, "low\r\n": FindingSeverityLow,
	} {
		severity, err := ParseFindingSeverity(input)
		require.NoError(t, err, input)
		require.Equal(t, expected, severity, input)

		confidence, err := ParseFindingConfidence(input)
		require.NoError(t, err, input)
		require.Equal(t, FindingConfidence(expected), confidence, input)
	}
}

func Test_parse_invalid_levels(t *testing.T) {
	for _, input := range []string{"", "informative", "critical", "1", "lo", "highest", "\x00"} {
		_, err := ParseFindingSeverity(input)
		require.ErrorIs(t, err, ErrInvalidLevel, input)
		_, err = ParseFindingConfidence(input)
		require.ErrorIs(t, err, ErrInvalidLevel, input)
	}
}

func rated(name string, severity FindingSeverity, confidence FindingConfidence) Finding {
	return FindingInstance{Name: name, Severity: severity, Confidence: confidence}
}

func Test_most_relevant_finding_prefers_severity(t *testing.T) {
	findings := []Finding{
		rated("a", FindingSeverityMedium, FindingConfidenceHigh),
		rated("b", FindingSeverityHigh, FindingConfidenceLow),
		rated("c", FindingSeverityLow, FindingConfidenceHigh),
	}
	require.Equal(t, "b", GetMostRelevantFinding(findings).GetName())
}

func Test_most_relevant_finding_uses_confidence_on_equal_severity(t *testing.T) {
	findings := []Finding{
		rated("a", FindingSeverityHigh, FindingConfidenceLow),
		rated("b", FindingSeverityHigh, FindingConfidenceHigh),
		rated("c", FindingSeverityHigh, FindingConfidenceMedium),
	}
	require.Equal(t, "b", GetMostRelevantFinding(findings).GetName())
}

func Test_most_relevant_finding_keeps_first_on_equal_rating(t *testing.T) {
	findings := []Finding{
		rated("a", FindingSeverityMedium, FindingConfidenceMedium),
		rated("b", FindingSeverityMedium, FindingConfidenceMedium),
	}
	require.Equal(t, "a", GetMostRelevantFinding(findings).GetName())
	require.Equal(t, "a", GetMostRelevantFinding(findings[:1]).GetName())
}

func Test_is_at_least(t *testing.T) {
	finding := rated("a", FindingSeverityMedium, FindingConfidenceHigh)
	require.True(t, IsAtLeast(finding, FindingSeverityLow, FindingConfidenceLow))
	require.True(t, IsAtLeast(finding, FindingSeverityMedium, FindingConfidenceHigh))
	require.False(t, IsAtLeast(finding, FindingSeverityHigh, FindingConfidenceLow))

	uncertain := rated("b", FindingSeverityHigh, FindingConfidenceLow)
	require.True(t, IsAtLeast(uncertain, FindingSeverityHigh, FindingConfidenceLow))
	require.False(t, IsAtLeast(uncertain, FindingSeverityLow, FindingConfidenceMedium))
}
