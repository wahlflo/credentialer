package tokens

import (
	"github.com/stretchr/testify/require"
	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"
	"github.com/wahlflo/credentialer/pkg/interfaces"
	"strings"
	"testing"
)

func Test_GitLabPersonalAccessToken_positive_1(t *testing.T) {
	testContent := `
glpat-sTcw8wx5hh7LpUusAkVh
`
	pattern := GitLabPersonalAccessToken()
	matches := pattern.GetMatches("", []byte(testContent))
	require.Equal(t, 1, len(matches))
	require.Equal(t, "glpat-sTcw8wx5hh7LpUusAkVh", matches[0])
}

func Test_GitLabPersonalAccessToken_positive_2(t *testing.T) {
	testContent := `
glpat-SNixgZ5e6NWeo1Wwga11
`
	pattern := GitLabPersonalAccessToken()
	matches := pattern.GetMatches("", []byte(testContent))
	require.Equal(t, 1, len(matches))
	require.Equal(t, "glpat-SNixgZ5e6NWeo1Wwga11", matches[0])
}

func Test_GitLabPersonalAccessToken_positive_3(t *testing.T) {
	testContent := `
"glpat-SNixgZ5e6NWeo1Wwga11"
"glpat-SNixgZ5e6NWeo1Wwga12"
`
	pattern := GitLabPersonalAccessToken()
	matches := pattern.GetMatches("", []byte(testContent))
	require.Equal(t, 2, len(matches))
	require.Equal(t, "glpat-SNixgZ5e6NWeo1Wwga11", matches[0])
	require.Equal(t, "glpat-SNixgZ5e6NWeo1Wwga12", matches[1])
}

func Test_GitLabPersonalAccessToken_negative(t *testing.T) {
	testContent := `
glpat-SNixgZ5e6NWeo1Wwgas
xglpat-SNixgZ5e6NWeo1Wwga11
GLPAT-SNixgZ5e6NWeo1Wwga11
`
	pattern := GitLabPersonalAccessToken()
	matches := pattern.GetMatches("", []byte(testContent))
	require.Equal(t, 0, len(matches))
}

func Test_GitLabRunnerAuthenticationToken_positive(t *testing.T) {
	for _, token := range []string{
		"gl" + "rt-" + strings.Repeat("aB3_-", 4),
		"gl" + "rt-" + strings.Repeat("Zz9", 12),
	} {
		for _, content := range []string{token, "KEY=" + token + "\n", "x = \"" + token + "\"\r\n", "'" + token + "'"} {
			require.Equal(t, []string{token}, GitLabRunnerAuthenticationToken().GetMatches("", []byte(content)), content)
		}
	}
}

func Test_GitLabRunnerAuthenticationToken_negative(t *testing.T) {
	for _, content := range []string{
		"gl" + "rt-" + strings.Repeat("a", 19),
		"x" + "gl" + "rt-" + strings.Repeat("a", 20),
		"gl" + "rt-" + "EXAMPLE",
	} {
		require.Empty(t, GitLabRunnerAuthenticationToken().GetMatches("", []byte(content)), content)
	}
}

func Test_GitLabRunnerRegistrationToken_positive(t *testing.T) {
	for _, token := range []string{
		"GR" + "1348941" + strings.Repeat("aB3_-", 4),
		"GR" + "1348941" + strings.Repeat("Zz9", 12),
	} {
		for _, content := range []string{token, "KEY=" + token + "\n", "x = \"" + token + "\"\r\n", "'" + token + "'"} {
			require.Equal(t, []string{token}, GitLabRunnerRegistrationToken().GetMatches("", []byte(content)), content)
		}
	}
}

func Test_GitLabRunnerRegistrationToken_negative(t *testing.T) {
	for _, content := range []string{
		"GR" + "1348941" + strings.Repeat("a", 19),
		"x" + "GR" + "1348941" + strings.Repeat("a", 20),
		"GR" + "1348941" + "EXAMPLE",
	} {
		require.Empty(t, GitLabRunnerRegistrationToken().GetMatches("", []byte(content)), content)
	}
}

func Test_GitLabDeployToken_positive(t *testing.T) {
	for _, token := range []string{
		"gl" + "dt-" + strings.Repeat("aB3_-", 4),
		"gl" + "dt-" + strings.Repeat("Zz9", 12),
	} {
		for _, content := range []string{token, "KEY=" + token + "\n", "x = \"" + token + "\"\r\n", "'" + token + "'"} {
			require.Equal(t, []string{token}, GitLabDeployToken().GetMatches("", []byte(content)), content)
		}
	}
}

func Test_GitLabDeployToken_negative(t *testing.T) {
	for _, content := range []string{
		"gl" + "dt-" + strings.Repeat("a", 19),
		"x" + "gl" + "dt-" + strings.Repeat("a", 20),
		"gl" + "dt-" + "EXAMPLE",
	} {
		require.Empty(t, GitLabDeployToken().GetMatches("", []byte(content)), content)
	}
}

func Test_GitLabFeedToken_positive(t *testing.T) {
	for _, token := range []string{
		"gl" + "ft-" + strings.Repeat("aB3_-", 4),
		"gl" + "ft-" + strings.Repeat("Zz9", 12),
	} {
		for _, content := range []string{token, "KEY=" + token + "\n", "x = \"" + token + "\"\r\n", "'" + token + "'"} {
			require.Equal(t, []string{token}, GitLabFeedToken().GetMatches("", []byte(content)), content)
		}
	}
}

func Test_GitLabFeedToken_negative(t *testing.T) {
	for _, content := range []string{
		"gl" + "ft-" + strings.Repeat("a", 19),
		"x" + "gl" + "ft-" + strings.Repeat("a", 20),
		"gl" + "ft-" + "EXAMPLE",
	} {
		require.Empty(t, GitLabFeedToken().GetMatches("", []byte(content)), content)
	}
}

func Test_GitLabScimOAuthToken_positive(t *testing.T) {
	for _, token := range []string{
		"gl" + "soat-" + strings.Repeat("aB3_-", 4),
		"gl" + "soat-" + strings.Repeat("Zz9", 12),
	} {
		for _, content := range []string{token, "KEY=" + token + "\n", "x = \"" + token + "\"\r\n", "'" + token + "'"} {
			require.Equal(t, []string{token}, GitLabScimOAuthToken().GetMatches("", []byte(content)), content)
		}
	}
}

func Test_GitLabScimOAuthToken_negative(t *testing.T) {
	for _, content := range []string{
		"gl" + "soat-" + strings.Repeat("a", 19),
		"x" + "gl" + "soat-" + strings.Repeat("a", 20),
		"gl" + "soat-" + "EXAMPLE",
	} {
		require.Empty(t, GitLabScimOAuthToken().GetMatches("", []byte(content)), content)
	}
}

func Test_GitLabPipelineTriggerToken_positive(t *testing.T) {
	for _, token := range []string{
		"gl" + "ptt-" + strings.Repeat("0123456789abcdef", 3)[:40],
	} {
		for _, content := range []string{token, "KEY=" + token + "\n", "x = \"" + token + "\"\r\n", "'" + token + "'"} {
			require.Equal(t, []string{token}, GitLabPipelineTriggerToken().GetMatches("", []byte(content)), content)
		}
	}
}

func Test_GitLabPipelineTriggerToken_negative(t *testing.T) {
	for _, content := range []string{
		"gl" + "ptt-" + strings.Repeat("0123456789abcdef", 3)[:19],
		"xgl" + "ptt-" + strings.Repeat("0123456789abcdef", 3)[:40],
	} {
		require.Empty(t, GitLabPipelineTriggerToken().GetMatches("", []byte(content)), content)
	}
}

func Test_GitLabCiBuildToken_positive(t *testing.T) {
	for _, token := range []string{
		"gl" + "cbt-" + "64" + "_" + strings.Repeat("aB3_-", 4),
	} {
		for _, content := range []string{token, "KEY=" + token + "\n", "x = \"" + token + "\"\r\n", "'" + token + "'"} {
			require.Equal(t, []string{token}, GitLabCiBuildToken().GetMatches("", []byte(content)), content)
		}
	}
}

func Test_GitLabCiBuildToken_negative(t *testing.T) {
	for _, content := range []string{
		"gl" + "cbt-" + "64" + "_" + strings.Repeat("a", 16),
		"gl" + "cbt-" + "64" + "_" + "...",
	} {
		require.Empty(t, GitLabCiBuildToken().GetMatches("", []byte(content)), content)
	}
}

func Test_GitLab_length_is_not_documented(t *testing.T) {
	for _, token := range []string{
		"gl" + "pat-" + "sTcw8wx5hh7LpUusAkVhTooLONG",
		"gl" + "pat-" + strings.Repeat("aB3_-", 6) + ".01." + "0w1a2b3c4", // routable token with dots
		"gl" + "ptt-" + strings.Repeat("0123456789ABCDEF", 3)[:41],
	} {
		var matches []string
		for _, pattern := range []func() patterns.Pattern{GitLabPersonalAccessToken, GitLabPipelineTriggerToken} {
			matches = append(matches, pattern().GetMatches("", []byte("TOKEN="+token+"\n"))...)
		}
		require.Equal(t, []string{token}, matches, token)
	}
}

func Test_GitLab_documented_prefixes(t *testing.T) {
	body := strings.Repeat("aB3_-", 5)
	for prefix, pattern := range map[string]func() patterns.Pattern{
		"glrt-":    GitLabRunnerAuthenticationToken,
		"glrtr-":   GitLabRunnerAuthenticationToken,
		"gloas-":   GitLabOAuthApplicationSecret,
		"gljsrt-":  GitLabJobScopedRunnerToken,
		"glimt-":   GitLabIncomingMailToken,
		"glagent-": GitLabAgentForKubernetesToken,
		"glwt-":    GitLabWorkspaceToken,
		"glffct-":  GitLabFeatureFlagsClientToken,
		"glhcat-":  GitLabHealthCheckAccessToken,
	} {
		token := prefix + body
		for _, content := range []string{token, "KEY=" + token + "\n", "x = \"" + token + "\"\r\n", "'" + token + "'"} {
			require.Equal(t, []string{token}, pattern().GetMatches("", []byte(content)), content)
		}
		require.Empty(t, pattern().GetMatches("", []byte(prefix+body[:19])), prefix)
		require.Empty(t, pattern().GetMatches("", []byte("x"+token)), prefix)
	}
	require.Equal(t, interfaces.FindingSeverityMedium, GitLabFeatureFlagsClientToken().GetSeverity())
	require.Equal(t, interfaces.FindingConfidenceHigh, GitLabFeatureFlagsClientToken().GetConfidence())
}
