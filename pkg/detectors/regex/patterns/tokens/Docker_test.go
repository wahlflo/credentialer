package tokens

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

var _ = strings.Repeat

func Test_DockerHubAccessToken_positive(t *testing.T) {
	for _, token := range []string{
		"dckr" + "_pat_" + strings.Repeat("aB3_-z9", 3) + "Qw7Er6",
		"dckr" + "_oat_" + strings.Repeat("aB3", 12),
	} {
		for _, content := range []string{token, "KEY=" + token + "\n", "x = \"" + token + "\"\r\n", "'" + token + "'"} {
			require.Equal(t, []string{token}, DockerHubAccessToken().GetMatches("", []byte(content)), content)
		}
	}
}

func Test_DockerHubAccessToken_negative(t *testing.T) {
	for _, content := range []string{
		"dckr" + "_pat_" + strings.Repeat("a", 26),
		"xdckr" + "_pat_" + strings.Repeat("a", 27),
		"dckr" + "_xyz_" + strings.Repeat("a", 27),
	} {
		require.Empty(t, DockerHubAccessToken().GetMatches("", []byte(content)), content)
	}
}
