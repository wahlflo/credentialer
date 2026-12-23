package tokens

import (
	"github.com/stretchr/testify/require"
	"strings"
	"testing"
)

func Test_google_cloud_api_key(t *testing.T) {
	testContent := `
AIzaSyAxGxV2ApArc3rtM3WgYk0_wEaQx_wdOOg
`
	pattern := GoogleCloudApiKey()
	matches := pattern.GetMatches("", []byte(testContent))
	require.Equal(t, 1, len(matches))
	require.Equal(t, "AIzaSyAxGxV2ApArc3rtM3WgYk0_wEaQx_wdOOg", matches[0])
}

func Test_GoogleOAuthClientSecret_positive(t *testing.T) {
	for _, token := range []string{
		"GOC" + "SPX-" + strings.Repeat("aB3_-z9", 4),
	} {
		for _, content := range []string{token, "KEY=" + token + "\n", "x = \"" + token + "\"\r\n", "'" + token + "'"} {
			require.Equal(t, []string{token}, GoogleOAuthClientSecret().GetMatches("", []byte(content)), content)
		}
	}
}

func Test_GoogleOAuthClientSecret_negative(t *testing.T) {
	for _, content := range []string{
		"GOC" + "SPX-" + strings.Repeat("a", 27),
		"GOC" + "SPX-" + strings.Repeat("a", 29),
		"xGOC" + "SPX-" + strings.Repeat("a", 28),
		"goc" + "spx-" + strings.Repeat("a", 28),
	} {
		require.Empty(t, GoogleOAuthClientSecret().GetMatches("", []byte(content)), content)
	}
}

func Test_GoogleOAuthAccessToken_positive(t *testing.T) {
	for _, token := range []string{
		"ya" + "29." + strings.Repeat("aB3_-xY9", 5) + "aB",
	} {
		requireTokenMatches(t, GoogleOAuthAccessToken(), token)
	}
}

func Test_GoogleOAuthAccessToken_negative(t *testing.T) {
	for _, content := range []string{
		"ya29.short",
		"ya" + "29." + strings.Repeat("aB3_-xY9", 3),
		"x" + "ya" + "29." + strings.Repeat("aB3_-xY9", 5) + "aB",
	} {
		require.Empty(t, GoogleOAuthAccessToken().GetMatches("", []byte(content)), content)
	}
}
