package tokens

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func Test_AtlassianApiToken_positive(t *testing.T) {
	for _, token := range []string{
		"ATA" + "TT3" + strings.Repeat("xFf_9-", 30) + "aB3=Cd", // current format with ~190 characters
		"ATA" + "TT3" + strings.Repeat("aB3", 61) + "=0A1B2C3D",
		"ATA" + "T" + strings.Repeat("aB3_", 13), // variable length, only the prefix is documented
		"ATA" + "T" + strings.Repeat("aB3", 100),
	} {
		for _, content := range []string{token, "JIRA_TOKEN=" + token + "\n", "x = \"" + token + "\"\r\n", "'" + token + "'"} {
			require.Equal(t, []string{token}, AtlassianApiToken().GetMatches("", []byte(content)), content)
		}
	}
}

func Test_AtlassianApiToken_negative(t *testing.T) {
	for _, content := range []string{
		"ATA" + "T" + strings.Repeat("a", 49), // too short
		"xATA" + "T" + strings.Repeat("a", 60),
		"ata" + "t" + strings.Repeat("a", 60), // prefix is upper case
		"ATA" + "TT3" + "...",
		"batata",
	} {
		require.Empty(t, AtlassianApiToken().GetMatches("", []byte(content)), content)
	}
}
