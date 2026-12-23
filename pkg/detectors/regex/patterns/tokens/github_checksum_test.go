package tokens

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"
	"github.com/wahlflo/credentialer/pkg/interfaces"
)

// test vectors computed independently with Python: base62(zlib.crc32(entropy)), alphabet 0-9A-Za-z
var gitHubChecksumVectors = map[string]string{
	strings.Repeat("a", 30):     "1yLcDB",
	strings.Repeat("A1b2C3", 5): "1vFUtT",
	strings.Repeat("0", 30):     "2C8GjS",
	strings.Repeat("Zz9", 10):   "0wbWHC", // leading zero padding
}

func Test_encodeBase62(t *testing.T) {
	require.Equal(t, "000000", encodeBase62(0, 6))
	require.Equal(t, "00000z", encodeBase62(61, 6))
	require.Equal(t, "000010", encodeBase62(62, 6))
	require.Equal(t, "4gfFC3", encodeBase62(^uint32(0), 6))
}

func Test_hasValidGitHubChecksum_valid(t *testing.T) {
	for entropy, checksum := range gitHubChecksumVectors {
		for _, prefix := range []string{"ghp_", "gho_", "ghu_", "ghs_", "ghr_"} {
			require.True(t, hasValidGitHubChecksum(prefix+entropy+checksum), prefix+entropy+checksum)
		}
	}
}

func Test_hasValidGitHubChecksum_invalid(t *testing.T) {
	entropy := strings.Repeat("a", 30)
	for _, token := range []string{
		"ghp_" + entropy + "1yLcDC",                 // wrong checksum
		"ghp_" + entropy + "1ylcdb",                 // checksum is case-sensitive
		"ghp_" + strings.Repeat("b", 30) + "1yLcDB", // entropy does not fit the checksum
		"ghp_" + strings.Repeat("x", 36),            // placeholder
		"ghp_" + entropy + "1yLcD",                  // too short
		"",
	} {
		require.False(t, hasValidGitHubChecksum(token), token)
	}
}

func Test_GitHub_quality_check_keeps_valid_tokens(t *testing.T) {
	token := "ghp_" + strings.Repeat("a", 30) + "1yLcDB"
	finding := performGitHubQualityCheck(GitHubPersonalAccessToken().GetPatternName(), token)
	require.Equal(t, interfaces.FindingPriorityHigh, finding.GetFindingPriority())
	require.Equal(t, "GitHub - Personal Access Token", finding.GetName())
}

func Test_GitHub_quality_check_downgrades_invalid_checksum(t *testing.T) {
	token := "ghp_" + strings.Repeat("x", 36)
	finding := performGitHubQualityCheck(GitHubPersonalAccessToken().GetPatternName(), token)
	require.NotNil(t, finding)
	require.Equal(t, interfaces.FindingPriorityLow, finding.GetFindingPriority())
	require.Equal(t, "GitHub - Personal Access Token (invalid checksum, probably a placeholder)", finding.GetName())
	require.Equal(t, token, finding.GetValue())
}

func Test_all_classic_GitHub_patterns_validate_checksum(t *testing.T) {
	entropy := strings.Repeat("a", 30)
	for prefix, pattern := range map[string]patterns.Pattern{
		"ghp_": GitHubPersonalAccessToken(),
		"gho_": GitHubOAuthAccessToken(),
		"ghu_": GitHubAppUserToServerToken(),
		"ghs_": GitHubServerToServerToken(),
		"ghr_": GitHubAppRefreshToken(),
	} {
		valid := interfaces.FindingInstance{Value: prefix + entropy + "1yLcDB", Priority: interfaces.FindingPriorityHigh}
		require.Equal(t, interfaces.FindingPriorityHigh, pattern.PerformQualityCheck(valid, nil, nil).GetFindingPriority(), prefix)
		invalid := interfaces.FindingInstance{Value: prefix + entropy + "000000", Priority: interfaces.FindingPriorityHigh}
		require.Equal(t, interfaces.FindingPriorityLow, pattern.PerformQualityCheck(invalid, nil, nil).GetFindingPriority(), prefix)
	}
}

func performGitHubQualityCheck(name string, token string) interfaces.Finding {
	finding := interfaces.FindingInstance{Name: name, Value: token, ContainsValue: true, Priority: interfaces.FindingPriorityHigh}
	return GitHubPersonalAccessToken().PerformQualityCheck(finding, nil, nil)
}
