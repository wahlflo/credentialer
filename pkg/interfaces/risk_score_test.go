package interfaces

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func Test_risk_score_matrix(t *testing.T) {
	expected := map[FindingSeverity]map[FindingConfidence]RiskScore{
		FindingSeverityLow:    {FindingConfidenceLow: 1, FindingConfidenceMedium: 2, FindingConfidenceHigh: 3},
		FindingSeverityMedium: {FindingConfidenceLow: 2, FindingConfidenceMedium: 4, FindingConfidenceHigh: 6},
		FindingSeverityHigh:   {FindingConfidenceLow: 3, FindingConfidenceMedium: 6, FindingConfidenceHigh: 9},
	}
	for severity, row := range expected {
		for confidence, score := range row {
			require.Equal(t, score, CalculateRiskScore(severity, confidence), "%s / %s", severity.ToString(), confidence.ToString())
			require.Equal(t, score, GetRiskScore(FindingInstance{Severity: severity, Confidence: confidence}))
		}
	}
}

func Test_risk_score_bounds(t *testing.T) {
	require.Equal(t, MinRiskScore, CalculateRiskScore(FindingSeverityLow, FindingConfidenceLow))
	require.Equal(t, MaxRiskScore, CalculateRiskScore(FindingSeverityHigh, FindingConfidenceHigh))
}

func Test_risk_score_grows_with_severity_and_confidence(t *testing.T) {
	for severity := FindingSeverityLow; severity <= FindingSeverityHigh; severity++ {
		for confidence := FindingConfidenceLow; confidence <= FindingConfidenceHigh; confidence++ {
			score := CalculateRiskScore(severity, confidence)
			if severity < FindingSeverityHigh {
				require.Less(t, score, CalculateRiskScore(severity+1, confidence))
			}
			if confidence < FindingConfidenceHigh {
				require.Less(t, score, CalculateRiskScore(severity, confidence+1))
			}
		}
	}
}
