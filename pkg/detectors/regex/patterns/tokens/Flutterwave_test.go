package tokens

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

var _ = strings.Repeat

func Test_FlutterwaveSecretKey_positive(t *testing.T) {
	for _, token := range []string{
		"FLW" + "SECK-" + strings.Repeat("a1b2c3d4", 4) + "-X",
	} {
		requireTokenMatches(t, FlutterwaveSecretKey(), token)
	}
}

func Test_FlutterwaveSecretKey_negative(t *testing.T) {
	for _, content := range []string{
		"FLW" + "SECK_TEST-" + strings.Repeat("a1b2c3d4", 4) + "-X",
		"FLW" + "SECK-" + strings.Repeat("a1b2c3d4", 3) + "a1b2c3d" + "-X",
		"FLW" + "SECK-" + strings.Repeat("a1b2c3d4", 4) + "-XY",
	} {
		require.Empty(t, FlutterwaveSecretKey().GetMatches("", []byte(content)), content)
	}
}
