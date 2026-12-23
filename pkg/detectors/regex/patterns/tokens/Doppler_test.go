package tokens

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// random part of the example tokens in https://docs.doppler.com/reference/auth-token-formats
var dopplerRandomPart = "bAqhcVzrhy5cRHkOlNTc0Ve6w5NUDCpcutm8vGE9myi"

func Test_DopplerToken_documented_formats(t *testing.T) {
	for _, prefix := range []string{"dp.ct.", "dp.pt.", "dp.st.", "dp.st.dev.", "dp.st.prd_eu-1.", "dp.sa.", "dp.said.", "dp.scim.", "dp.audit."} {
		token := prefix + dopplerRandomPart
		for _, content := range []string{token, "DOPPLER_TOKEN=" + token + "\n", "x = \"" + token + "\"\r\n"} {
			require.Equal(t, []string{token}, DopplerToken().GetMatches("", []byte(content)), content)
		}
	}
}

func Test_DopplerToken_length_of_random_part(t *testing.T) {
	for _, length := range []int{40, 44} {
		token := "dp.pt." + strings.Repeat("aB3", 15)[:length]
		require.Equal(t, []string{token}, DopplerToken().GetMatches("", []byte(token)))
	}
	for _, length := range []int{39, 45} {
		token := "dp.pt." + strings.Repeat("aB3", 15)[:length]
		require.Empty(t, DopplerToken().GetMatches("", []byte(token)), token)
	}
}

func Test_DopplerToken_negative(t *testing.T) {
	for _, content := range []string{
		"dp.xx." + dopplerRandomPart,                                 // unknown token type
		"dp.pt.dev." + dopplerRandomPart,                             // only service tokens have an environment
		"dp.st.d." + dopplerRandomPart,                               // environment too short
		"dp.st.DEV." + dopplerRandomPart,                             // environment is lower case
		"dp.st." + strings.Repeat("e", 36) + "." + dopplerRandomPart, // environment too long
		"xdp.pt." + dopplerRandomPart,
		"dp.pt." + dopplerRandomPart[:20] + "-" + dopplerRandomPart[21:], // only alphanumeric
	} {
		require.Empty(t, DopplerToken().GetMatches("", []byte(content)), content)
	}
}
