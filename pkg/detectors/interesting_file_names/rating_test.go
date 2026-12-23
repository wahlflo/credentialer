package interesting_file_names

import (
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/wahlflo/credentialer/pkg/interfaces"
)

func Test_all_default_patterns_have_a_valid_rating(t *testing.T) {
	for _, p := range loadDefaultPatterns() {
		require.GreaterOrEqual(t, p.GetSeverity(), interfaces.FindingSeverityLow, p.GetDetectedFileType())
		require.LessOrEqual(t, p.GetSeverity(), interfaces.FindingSeverityHigh, p.GetDetectedFileType())
		require.GreaterOrEqual(t, p.GetConfidence(), interfaces.FindingConfidenceLow, p.GetDetectedFileType())
		require.LessOrEqual(t, p.GetConfidence(), interfaces.FindingConfidenceHigh, p.GetDetectedFileType())
	}
}

func requireRating(t *testing.T, path string, severity interfaces.FindingSeverity, confidence interfaces.FindingConfidence) {
	t.Helper()
	findings := check(t, baseName(path), path)
	require.Len(t, findings, 1, path)
	require.Equal(t, severity, findings[0].GetSeverity(), path)
	require.Equal(t, confidence, findings[0].GetConfidence(), path)
}

func Test_generic_file_names_have_low_confidence(t *testing.T) {
	requireRating(t, "/etc/nginx/nginx.conf", interfaces.FindingSeverityLow, interfaces.FindingConfidenceLow)
	requireRating(t, "/src/password_reset.js", interfaces.FindingSeverityMedium, interfaces.FindingConfidenceLow)
	requireRating(t, "/repo/.env", interfaces.FindingSeverityMedium, interfaces.FindingConfidenceMedium)
}

func Test_most_relevant_file_name_pattern_is_reported(t *testing.T) {
	// matches ".key" (high / medium) and "secret" (medium / low)
	requireRating(t, "/certs/secret.key", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceMedium)
	// matches "password" (medium / low) and ".conf" (low / low)
	requireRating(t, "/etc/password.conf", interfaces.FindingSeverityMedium, interfaces.FindingConfidenceLow)
	// matches "secret" (medium / low) and ".env" (medium / medium): equal severity, higher confidence wins
	requireRating(t, "/repo/secret.env", interfaces.FindingSeverityMedium, interfaces.FindingConfidenceMedium)
}
