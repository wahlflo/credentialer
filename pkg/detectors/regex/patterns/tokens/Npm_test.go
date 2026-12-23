package tokens

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/wahlflo/credentialer/pkg/interfaces"
)

var _ = strings.Repeat

func Test_NpmAccessToken_positive(t *testing.T) {
	for _, token := range []string{
		"npm" + "_" + strings.Repeat("a", 30) + "1yLcDB",
		"npm" + "_" + strings.Repeat("Zz9", 10) + "0wbWHC",
	} {
		for _, content := range []string{token, "KEY=" + token + "\n", "x = \"" + token + "\"\r\n", "'" + token + "'"} {
			require.Equal(t, []string{token}, NpmAccessToken().GetMatches("", []byte(content)), content)
		}
	}
}

func Test_NpmAccessToken_negative(t *testing.T) {
	for _, content := range []string{
		"npm" + "_" + strings.Repeat("a", 35),
		"npm" + "_" + strings.Repeat("a", 37),
		"xnpm" + "_" + strings.Repeat("a", 30) + "1yLcDB",
		"npm" + "_" + strings.Repeat("a", 29) + "-" + "1yLcDB",
		"npm_install",
	} {
		require.Empty(t, NpmAccessToken().GetMatches("", []byte(content)), content)
	}
}

func Test_NpmAccessToken_checksum(t *testing.T) {
	pattern := NpmAccessToken()
	valid := interfaces.FindingInstance{Name: pattern.GetPatternName(), Value: "npm" + "_" + strings.Repeat("a", 30) + "1yLcDB", Priority: interfaces.FindingPriorityHigh}
	require.Equal(t, interfaces.FindingPriorityHigh, pattern.PerformQualityCheck(valid, nil, nil).GetFindingPriority())

	invalid := interfaces.FindingInstance{Name: pattern.GetPatternName(), Value: "npm" + "_" + strings.Repeat("x", 36), Priority: interfaces.FindingPriorityHigh}
	finding := pattern.PerformQualityCheck(invalid, nil, nil)
	require.Equal(t, interfaces.FindingPriorityLow, finding.GetFindingPriority())
	require.Equal(t, "npm - Access Token (invalid checksum, probably a placeholder)", finding.GetName())
}
