package tokens

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

var (
	slackBotPrefix  = "xox" + "b-"
	slackUserPrefix = "xox" + "p-"
)

func Test_SlackBotToken_variable_segment_lengths(t *testing.T) {
	for _, token := range []string{
		slackBotPrefix + "1234567890-1234567890-" + strings.Repeat("aB3", 8),       // 10 digits
		slackBotPrefix + "12345678901-12345678901-" + strings.Repeat("aB3", 8),     // 11 digits
		slackBotPrefix + "1234567890123-1234567890123-" + strings.Repeat("aB", 17), // 13 digits, 34 chars
	} {
		matches := SlackOAuthBotAccessToken().GetMatches("", []byte("SLACK_TOKEN="+token+"\n"))
		require.Equal(t, []string{token}, matches)
	}
}

func Test_SlackBotToken_negative(t *testing.T) {
	content := strings.Join([]string{
		slackBotPrefix + "123456789-1234567890-" + strings.Repeat("aB3", 8),        // 9 digits
		slackBotPrefix + "12345678901234-1234567890-" + strings.Repeat("aB3", 8),   // 14 digits
		slackBotPrefix + "1234567890-1234567890-" + strings.Repeat("a", 23),        // secret too short
		slackBotPrefix + "1234567890-1234567890-" + strings.Repeat("a", 35),        // secret too long
		"x" + slackBotPrefix + "1234567890-1234567890-" + strings.Repeat("aB3", 8), // part of a word
	}, "\n")
	require.Empty(t, SlackOAuthBotAccessToken().GetMatches("", []byte(content)))
}

func Test_SlackUserToken_three_and_four_segments(t *testing.T) {
	for _, token := range []string{
		slackUserPrefix + "1234567890-12345678901-" + strings.Repeat("aB3", 8),
		slackUserPrefix + "1234567890-1234567890-1234567890123-" + strings.Repeat("0123456789abcdef", 2),
	} {
		matches := SlackOAuthUserAccessToken().GetMatches("", []byte(token))
		require.Equal(t, []string{token}, matches)
	}
}

func Test_SlackUserToken_negative(t *testing.T) {
	content := slackUserPrefix + "123-456-" + strings.Repeat("aB3", 8)
	require.Empty(t, SlackOAuthUserAccessToken().GetMatches("", []byte(content)))
}

func Test_SlackAppLevelToken_positive(t *testing.T) {
	for _, token := range []string{
		"xa" + "pp-1-" + "A0123456789-1234567890123-" + strings.Repeat("0123456789abcdef", 4),
	} {
		for _, content := range []string{token, "KEY=" + token + "\n", "x = \"" + token + "\"\r\n", "'" + token + "'"} {
			require.Equal(t, []string{token}, SlackAppLevelToken().GetMatches("", []byte(content)), content)
		}
	}
}

func Test_SlackAppLevelToken_negative(t *testing.T) {
	for _, content := range []string{
		"xa" + "pp-1-" + "A0123456789-1234567890123-" + strings.Repeat("0123456789abcdef", 4)[:63],
		"xa" + "pp-1-" + "A0123456789-1234567890123-" + strings.Repeat("0123456789abcdef", 4) + "0",
		"xa" + "pp-1-" + "a0123456789-1234567890123-" + strings.Repeat("0123456789abcdef", 4),
		"xa" + "pp-1-" + "A0123456789-1234567890123-" + strings.Repeat("0123456789abcdeg", 4),
	} {
		require.Empty(t, SlackAppLevelToken().GetMatches("", []byte(content)), content)
	}
}

func Test_SlackWebhookUrl_positive(t *testing.T) {
	host := "https://hooks." + "slack.com/"
	for _, url := range []string{
		host + "services/T00000000/B00000000/" + strings.Repeat("X", 24),
		host + "services/T0123ABCDEF/B0123ABCDEFG/" + strings.Repeat("aB3", 8), // longer IDs
		host + "workflows/T0123ABCD/A0123ABCD/123456789012345678/" + strings.Repeat("aB3", 8),
		host + "triggers/T0123ABCD/1234567890123/" + strings.Repeat("0123456789abcdef", 2),
	} {
		for _, content := range []string{url, "url = \"" + url + "\"\n", "curl -X POST " + url + " -d '{}'"} {
			require.Equal(t, []string{url}, SlackWebhookToken().GetMatches("", []byte(content)), content)
		}
	}
}

func Test_SlackWebhookUrl_negative(t *testing.T) {
	host := "https://hooks." + "slack.com/"
	for _, content := range []string{
		host + "services/",
		host + "services/T00000000/B00000000",
		host + "other/T00000000/B00000000/" + strings.Repeat("X", 24),
		"https://example.com/services/T00000000/B00000000/" + strings.Repeat("X", 24),
		host + "services/t00000000/B00000000/" + strings.Repeat("X", 24),
	} {
		require.Empty(t, SlackWebhookToken().GetMatches("", []byte(content)), content)
	}
}

func Test_SlackWebhookUrl_name(t *testing.T) {
	require.Equal(t, "Slack - Webhook URL", SlackWebhookToken().GetPatternName())
}
