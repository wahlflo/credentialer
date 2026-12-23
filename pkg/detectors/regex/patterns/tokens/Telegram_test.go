package tokens

import (
	"github.com/stretchr/testify/require"
	"testing"
)

func Test_telegram_bot_token_positive(t *testing.T) {
	testContent := `
https://api.telegram.org/bot5875234851:AAG7sasdnsd782839213zGo-Kl_9qWeRtYu/getUpdates
`
	pattern := TelegramBotToken()
	matches := pattern.GetMatches("", []byte(testContent))
	require.Equal(t, 1, len(matches))
	require.Equal(t, "5875234851:AAG7sasdnsd782839213zGo-Kl_9qWeRtYu", matches[0])
}

func Test_telegram_bot_token_negative(t *testing.T) {
	testContent := `
BoT6:D
BOT7:ug
`
	pattern := TelegramBotToken()
	matches := pattern.GetMatches("", []byte(testContent))
	require.Equal(t, 0, len(matches))
}

func Test_telegram_bot_token_without_bot_prefix(t *testing.T) {
	// a token stored on its own must be detected too (issue #32)
	for _, content := range []string{
		"TELEGRAM_TOKEN=5875234851:AAG7sasdnsd782839213zGo-Kl_9qWeRtYu\n",
		"token: \"110201543:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw\"\r\n",
		"5875234851:AAG7sasdnsd782839213zGo-Kl_9qWeRtYu",
	} {
		matches := TelegramBotToken().GetMatches("", []byte(content))
		require.Equal(t, 1, len(matches), content)
		require.Contains(t, content, matches[0])
		require.NotContains(t, matches[0], "bot")
	}
}

func Test_telegram_bot_token_negative_invalid_tokens(t *testing.T) {
	content := `
12:30:00
5875234851:AAG7sasdnsd782839213zGo
5875234851:BAG7sasdnsd782839213zGo-Kl_9qWeRtYu
1234:AAG7sasdnsd782839213zGo-Kl_9qWeRtYu
x5875234851:AAG7sasdnsd782839213zGo-Kl_9qWeRtYu
robot5875234851:AAG7sasdnsd782839213zGo-Kl_9qWeRtYu
`
	require.Empty(t, TelegramBotToken().GetMatches("", []byte(content)))
}
