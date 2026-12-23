package tokens

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

var _ = strings.Repeat

func Test_DigitalOceanToken_positive(t *testing.T) {
	for _, token := range []string{
		"do" + "p_v1_" + strings.Repeat("0123456789abcdef", 4),
		"do" + "r_v1_" + strings.Repeat("0123456789abcdef", 4),
	} {
		for _, content := range []string{token, "KEY=" + token + "\n", "x = \"" + token + "\"\r\n", "'" + token + "'"} {
			require.Equal(t, []string{token}, DigitalOceanToken().GetMatches("", []byte(content)), content)
		}
	}
}

func Test_DigitalOceanToken_negative(t *testing.T) {
	for _, content := range []string{
		"do" + "p_v1_" + strings.Repeat("0123456789abcdef", 4)[:63],
		"do" + "x_v1_" + strings.Repeat("0123456789abcdef", 4),
		"do" + "p_v1_" + strings.Repeat("0123456789ABCDEF", 4),
	} {
		require.Empty(t, DigitalOceanToken().GetMatches("", []byte(content)), content)
	}
}
