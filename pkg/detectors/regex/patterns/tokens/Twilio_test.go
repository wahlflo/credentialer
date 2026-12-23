package tokens

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func Test_TwilioApiKey_positive(t *testing.T) {
	key := "SK" + strings.Repeat("0123456789abcdef", 2)
	matches := TwilioAccessToken().GetMatches("", []byte("TWILIO_API_KEY="+key+"\n"))
	require.Equal(t, []string{key}, matches)
}

func Test_TwilioApiKey_negative(t *testing.T) {
	content := strings.Join([]string{
		"55" + strings.Repeat("0123456789abcdef", 2),       // old, wrong prefix (issue #28)
		"SK" + strings.Repeat("0123456789abcdef", 2)[:31],  // too short
		"SK" + strings.Repeat("0123456789abcdef", 2) + "0", // too long
		"SK" + strings.Repeat("0123456789abcdeg", 2),       // not hex
		"XSK" + strings.Repeat("0123456789abcdef", 2),      // part of a longer word
	}, "\n")
	require.Empty(t, TwilioAccessToken().GetMatches("", []byte(content)))
}
