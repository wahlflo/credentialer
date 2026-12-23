package tokens

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

var _ = strings.Repeat

func Test_SentryOrganizationToken_positive(t *testing.T) {
	for _, token := range []string{
		"sn" + "trys_" + strings.Repeat("eyJpYXQiOjE2+/=_", 5),
	} {
		for _, content := range []string{token, "KEY=" + token + "\n", "x = \"" + token + "\"\r\n", "'" + token + "'"} {
			require.Equal(t, []string{token}, SentryOrganizationToken().GetMatches("", []byte(content)), content)
		}
	}
}

func Test_SentryOrganizationToken_negative(t *testing.T) {
	for _, content := range []string{
		"sn" + "trys_" + strings.Repeat("a", 59),
		"x" + "sn" + "trys_" + strings.Repeat("a", 60),
	} {
		require.Empty(t, SentryOrganizationToken().GetMatches("", []byte(content)), content)
	}
}

func Test_SentryUserToken_positive(t *testing.T) {
	for _, token := range []string{
		"sn" + "tryu_" + strings.Repeat("0123456789abcdef", 4),
	} {
		for _, content := range []string{token, "KEY=" + token + "\n", "x = \"" + token + "\"\r\n", "'" + token + "'"} {
			require.Equal(t, []string{token}, SentryUserToken().GetMatches("", []byte(content)), content)
		}
	}
}

func Test_SentryUserToken_negative(t *testing.T) {
	for _, content := range []string{
		"sn" + "tryu_" + strings.Repeat("0123456789abcdef", 4)[:63],
		"sn" + "tryu_" + strings.Repeat("0123456789abcdef", 4) + "a",
	} {
		require.Empty(t, SentryUserToken().GetMatches("", []byte(content)), content)
	}
}
