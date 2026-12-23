package regex

import (
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns/tokens"
	"github.com/wahlflo/credentialer/pkg/interfaces"
)

func Test_all_basic_patterns_have_a_valid_rating(t *testing.T) {
	for _, pattern := range BasicPattern {
		require.GreaterOrEqual(t, pattern.GetSeverity(), interfaces.FindingSeverityLow, pattern.GetPatternName())
		require.LessOrEqual(t, pattern.GetSeverity(), interfaces.FindingSeverityHigh, pattern.GetPatternName())
		require.GreaterOrEqual(t, pattern.GetConfidence(), interfaces.FindingConfidenceLow, pattern.GetPatternName())
		require.LessOrEqual(t, pattern.GetConfidence(), interfaces.FindingConfidenceHigh, pattern.GetPatternName())
	}
}

func Test_ratings_of_selected_patterns(t *testing.T) {
	// tokens with a unique prefix (and checksum) are certain
	require.Equal(t, interfaces.FindingConfidenceHigh, tokens.GitHubPersonalAccessToken().GetConfidence())
	require.Equal(t, interfaces.FindingSeverityHigh, tokens.GitHubPersonalAccessToken().GetSeverity())
	// the AWS secret key has no structure, any quoted string with 40 characters matches
	require.Equal(t, interfaces.FindingConfidenceLow, tokens.AwsSecretKey().GetConfidence())
	require.Equal(t, interfaces.FindingSeverityHigh, tokens.AwsSecretKey().GetSeverity())
}

func Test_finding_gets_rating_of_pattern(t *testing.T) {
	output := &collectingOutput{}
	content := "key = \"" + "AKIA" + "ABCDEFGHIJKLMNOP\"\r\n"
	require.NoError(t, NewRegexDetector().Check(output, testFile{content: []byte(content)}))
	require.NotEmpty(t, output.findings)
	for _, finding := range output.findings {
		if finding.GetName() == "AWS - Access Key ID" {
			require.Equal(t, interfaces.FindingSeverityHigh, finding.GetSeverity())
			require.Equal(t, interfaces.FindingConfidenceHigh, finding.GetConfidence())
			return
		}
	}
	require.Fail(t, "no AWS access key finding")
}
