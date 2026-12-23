package tokens

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

var _ = strings.Repeat

func Test_AtlassianApiToken_positive(t *testing.T) {
	for _, token := range []string{
		"AT" + "ATT3" + strings.Repeat("xFf_9-", 30) + "aB3=Cd",
	} {
		for _, content := range []string{token, "KEY=" + token + "\n", "x = \"" + token + "\"\r\n", "'" + token + "'"} {
			require.Equal(t, []string{token}, AtlassianApiToken().GetMatches("", []byte(content)), content)
		}
	}
}

func Test_AtlassianApiToken_negative(t *testing.T) {
	for _, content := range []string{
		"AT" + "ATT3" + strings.Repeat("a", 185),
		"AT" + "ATT3" + strings.Repeat("a", 187),
		"x" + "AT" + "ATT3" + strings.Repeat("a", 186),
	} {
		require.Empty(t, AtlassianApiToken().GetMatches("", []byte(content)), content)
	}
}
