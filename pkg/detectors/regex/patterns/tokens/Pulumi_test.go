package tokens

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

var _ = strings.Repeat

func Test_PulumiAccessToken_positive(t *testing.T) {
	for _, token := range []string{
		"pu" + "l-" + strings.Repeat("0123456789abcdef", 2) + "01234567",
	} {
		requireTokenMatches(t, PulumiAccessToken(), token)
	}
}

func Test_PulumiAccessToken_negative(t *testing.T) {
	for _, content := range []string{
		"pu" + "l-" + strings.Repeat("0123456789ABCDEF", 2) + "01234567",
		"pu" + "l-" + strings.Repeat("0123456789abcdef", 2) + "0123456",
		"x" + "pu" + "l-" + strings.Repeat("0123456789abcdef", 2) + "01234567",
		"pul-EXAMPLE",
	} {
		require.Empty(t, PulumiAccessToken().GetMatches("", []byte(content)), content)
	}
}
