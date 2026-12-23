package tokens

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

var _ = strings.Repeat

func Test_PlanetScaleToken_positive(t *testing.T) {
	for _, token := range []string{
		"ps" + "cale_tkn_" + strings.Repeat("aB3_.-x9", 4),
		"ps" + "cale_pw_" + strings.Repeat("aB3", 15),
	} {
		for _, content := range []string{token, "KEY=" + token + "\n", "x = \"" + token + "\"\r\n", "'" + token + "'"} {
			require.Equal(t, []string{token}, PlanetScaleToken().GetMatches("", []byte(content)), content)
		}
	}
}

func Test_PlanetScaleToken_negative(t *testing.T) {
	for _, content := range []string{
		"ps" + "cale_tkn_" + strings.Repeat("a", 31),
		"ps" + "cale_xyz_" + strings.Repeat("a", 40),
	} {
		require.Empty(t, PlanetScaleToken().GetMatches("", []byte(content)), content)
	}
}

func Test_PlanetScaleToken_no_maximum_length(t *testing.T) {
	// the length is not documented by PlanetScale
	token := "ps" + "cale_tkn_" + strings.Repeat("aB3", 40)
	require.Equal(t, []string{token}, PlanetScaleToken().GetMatches("", []byte("PLANETSCALE_SERVICE_TOKEN="+token+"\n")))
}

func Test_PlanetScaleToken_placeholder_from_documentation(t *testing.T) {
	// "pscale_tkn_..." is used as placeholder in https://planetscale.com/docs/mcp/service-token
	require.Empty(t, PlanetScaleToken().GetMatches("", []byte("Authorization: Bearer pscale_tkn_...")))
}
