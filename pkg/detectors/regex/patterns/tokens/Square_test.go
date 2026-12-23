package tokens

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

var _ = strings.Repeat

func Test_SquareAccessToken_positive(t *testing.T) {
	for _, token := range []string{
		"sq" + "0atp-" + strings.Repeat("aB3_-z9", 3) + "Q",
	} {
		for _, content := range []string{token, "KEY=" + token + "\n", "x = \"" + token + "\"\r\n", "'" + token + "'"} {
			require.Equal(t, []string{token}, SquareAccessToken().GetMatches("", []byte(content)), content)
		}
	}
}

func Test_SquareAccessToken_negative(t *testing.T) {
	for _, content := range []string{
		"sq" + "0atp-" + strings.Repeat("a", 21),
		"sq" + "0atp-" + strings.Repeat("a", 23),
		"x" + "sq" + "0atp-" + strings.Repeat("a", 22),
	} {
		require.Empty(t, SquareAccessToken().GetMatches("", []byte(content)), content)
	}
}

func Test_SquareOAuthSecret_positive(t *testing.T) {
	for _, token := range []string{
		"sq" + "0csp-" + strings.Repeat("aB3_-z9", 6) + "Q",
	} {
		for _, content := range []string{token, "KEY=" + token + "\n", "x = \"" + token + "\"\r\n", "'" + token + "'"} {
			require.Equal(t, []string{token}, SquareOAuthSecret().GetMatches("", []byte(content)), content)
		}
	}
}

func Test_SquareOAuthSecret_negative(t *testing.T) {
	for _, content := range []string{
		"sq" + "0csp-" + strings.Repeat("a", 42),
		"sq" + "0csp-" + strings.Repeat("a", 44),
	} {
		require.Empty(t, SquareOAuthSecret().GetMatches("", []byte(content)), content)
	}
}

func Test_SquareApplicationId_positive(t *testing.T) {
	for _, token := range []string{
		"sq" + "0idp-" + strings.Repeat("aB3_-xY9", 2) + "aB3x9Q",
		"sq" + "0idb-" + strings.Repeat("aB3_-xY9", 2) + "aB3x9Q",
	} {
		requireTokenMatches(t, SquareApplicationId(), token)
	}
}

func Test_SquareApplicationId_negative(t *testing.T) {
	for _, content := range []string{
		"sq0idp-short",
		"x" + "sq" + "0idp-" + strings.Repeat("aB3_-xY9", 2) + "aB3x9Q",
		"sq" + "0idp-" + strings.Repeat("aB3xY9Zq", 6),
	} {
		require.Empty(t, SquareApplicationId().GetMatches("", []byte(content)), content)
	}
}
