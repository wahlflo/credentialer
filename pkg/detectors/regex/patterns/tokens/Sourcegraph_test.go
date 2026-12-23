package tokens

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

var _ = strings.Repeat

func Test_SourcegraphAccessToken_positive(t *testing.T) {
	for _, token := range []string{
		"sg" + "p_" + strings.Repeat("0123456789abcdef", 1) + "_" + strings.Repeat("0123456789abcdef", 2) + "01234567",
		"sg" + "p_" + "local_" + strings.Repeat("0123456789abcdef", 2) + "01234567",
		"sg" + "p_" + strings.Repeat("0123456789abcdef", 2) + "01234567",
	} {
		requireTokenMatches(t, SourcegraphAccessToken(), token)
	}
}

func Test_SourcegraphAccessToken_negative(t *testing.T) {
	for _, content := range []string{
		"sg" + "p_" + strings.Repeat("0123456789abcdef", 2) + "0123456g",
		"sg" + "p_" + strings.Repeat("0123456789abcdef", 2) + "0123456",
		"sg" + "p_" + "remote_" + strings.Repeat("0123456789abcdef", 2) + "01234567",
		"sgp_EXAMPLE",
	} {
		require.Empty(t, SourcegraphAccessToken().GetMatches("", []byte(content)), content)
	}
}

func Test_SourcegraphCodyGatewayKey_positive(t *testing.T) {
	for _, token := range []string{
		"sl" + "k_" + strings.Repeat("0123456789abcdef", 4),
	} {
		requireTokenMatches(t, SourcegraphCodyGatewayKey(), token)
	}
}

func Test_SourcegraphCodyGatewayKey_negative(t *testing.T) {
	for _, content := range []string{
		"sl" + "k_" + strings.Repeat("0123456789abcdef", 3) + "0123456789abcde",
		"sl" + "k_" + strings.Repeat("0123456789abcdef", 3) + "0123456789abcdeG",
		"slk_EXAMPLE",
	} {
		require.Empty(t, SourcegraphCodyGatewayKey().GetMatches("", []byte(content)), content)
	}
}
