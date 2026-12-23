package tokens

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

var _ = strings.Repeat

func Test_DopplerToken_positive(t *testing.T) {
	for _, token := range []string{
		"dp" + ".pt." + strings.Repeat("aB3xY9Zq", 5),
		"dp" + ".st." + strings.Repeat("aB3x", 11),
	} {
		for _, content := range []string{token, "KEY=" + token + "\n", "x = \"" + token + "\"\r\n", "'" + token + "'"} {
			require.Equal(t, []string{token}, DopplerToken().GetMatches("", []byte(content)), content)
		}
	}
}

func Test_DopplerToken_negative(t *testing.T) {
	for _, content := range []string{
		"dp" + ".pt." + strings.Repeat("a", 39),
		"dp" + ".pt." + strings.Repeat("a", 45),
		"dp" + ".xx." + strings.Repeat("a", 40),
	} {
		require.Empty(t, DopplerToken().GetMatches("", []byte(content)), content)
	}
}
