package tokens

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"
)

func Test_GitHubPersonalAccessToken_positive(t *testing.T) {
	testContent := `
ghp_6OueNgi8nQJ2GSekRmNOqlxZgPtkrY2dkxGS
`
	pattern := GitHubPersonalAccessToken()
	matches := pattern.GetMatches("", []byte(testContent))
	require.Equal(t, 1, len(matches))
	require.Equal(t, "ghp_6OueNgi8nQJ2GSekRmNOqlxZgPtkrY2dkxGS", matches[0])
}

func Test_GitHubPersonalAccessToken_negative(t *testing.T) {
	testContent := `
GHP_EXAMPLE_TEST_1
`
	pattern := GitHubPersonalAccessToken()
	matches := pattern.GetMatches("", []byte(testContent))
	require.Equal(t, 0, len(matches))
}

func Test_GitHubOAuthAccessToken_positive(t *testing.T) {
	testContent := `
access_token=gho_16C7e42F292c6912E7710c838347Ae178B4a&scope=repo%2Cgist&token_type=bearer
`
	pattern := GitHubOAuthAccessToken()
	matches := pattern.GetMatches("", []byte(testContent))
	require.Equal(t, 1, len(matches))
	require.Equal(t, "gho_16C7e42F292c6912E7710c838347Ae178B4a", matches[0])
}

func Test_GitHubTokens_no_special_characters(t *testing.T) {
	// [a-zA-z] also matched [ \ ] ^ _ and ` (issue #26); GitHub tokens are base62 only
	body := strings.Repeat("a", 18) + "^" + strings.Repeat("b", 17)
	for _, prefix := range []string{"ghp_", "gho_", "ghu_", "ghs_", "ghr_"} {
		content := []byte("token = " + prefix + body + "\n")
		for _, pattern := range []patterns.Pattern{
			GitHubPersonalAccessToken(), GitHubOAuthAccessToken(), GitHubAppUserToServerToken(),
			GitHubServerToServerToken(), GitHubAppRefreshToken(),
		} {
			require.Empty(t, pattern.GetMatches("", content), prefix)
		}
	}
}

func Test_GitHubTokens_all_prefixes_positive(t *testing.T) {
	body := strings.Repeat("A1b2C3", 6)
	tests := map[string]patterns.Pattern{
		"ghp_": GitHubPersonalAccessToken(),
		"gho_": GitHubOAuthAccessToken(),
		"ghu_": GitHubAppUserToServerToken(),
		"ghs_": GitHubServerToServerToken(),
		"ghr_": GitHubAppRefreshToken(),
	}
	for prefix, pattern := range tests {
		token := prefix + body
		require.Equal(t, []string{token}, pattern.GetMatches("", []byte(token)), prefix)
	}
}

func Test_GitHubFineGrainedPersonalAccessToken_positive(t *testing.T) {
	for _, token := range []string{
		"github_" + "pat_" + strings.Repeat("A1b2", 5) + "Cd" + "_" + strings.Repeat("x9Y8", 14) + "zZ1",
	} {
		for _, content := range []string{token, "KEY=" + token + "\n", "x = \"" + token + "\"\r\n", "'" + token + "'"} {
			require.Equal(t, []string{token}, GitHubFineGrainedPersonalAccessToken().GetMatches("", []byte(content)), content)
		}
	}
}

func Test_GitHubFineGrainedPersonalAccessToken_negative(t *testing.T) {
	for _, content := range []string{
		"github_" + "pat_" + strings.Repeat("A1b2", 5) + "Cd" + "_" + strings.Repeat("x9Y8", 14) + "zZ",
		"github_" + "pat_" + strings.Repeat("A1b2", 5) + "Cd" + "_" + strings.Repeat("x9Y8", 14) + "zZ12",
		"github_" + "pat_" + strings.Repeat("A1b2", 5) + "C-" + "_" + strings.Repeat("x9Y8", 14) + "zZ1",
		"x" + "github_" + "pat_" + strings.Repeat("A1b2", 5) + "Cd" + "_" + strings.Repeat("x9Y8", 14) + "zZ1",
		"github_pat_EXAMPLE",
	} {
		require.Empty(t, GitHubFineGrainedPersonalAccessToken().GetMatches("", []byte(content)), content)
	}
}
