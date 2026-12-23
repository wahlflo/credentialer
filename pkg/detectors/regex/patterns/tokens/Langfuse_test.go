package tokens

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

var _ = strings.Repeat

func Test_LangfuseSecretKey_positive(t *testing.T) {
	for _, token := range []string{
		"sk-" + "lf-" + "0a1b2c3d-0a1b-0a1b-0a1b-0a1b2c3d4e5f",
	} {
		requireTokenMatches(t, LangfuseSecretKey(), token)
	}
}

func Test_LangfuseSecretKey_negative(t *testing.T) {
	for _, content := range []string{
		"sk-" + "lf-" + "0A1B2C3D-0a1b-0a1b-0a1b-0a1b2c3d4e5f",
		"sk-" + "lf-" + "0a1b2c3d-0a1b-0a1b-0a1b-0a1b2c3d4e5",
		"sk-" + "lf-" + "0a1b2c3d-0a1b-0a1b-0a1b-0a1b2c3d4e5f" + "0",
		"pk-" + "lf-" + "0a1b2c3d-0a1b-0a1b-0a1b-0a1b2c3d4e5f",
		"sk-lf-...",
	} {
		require.Empty(t, LangfuseSecretKey().GetMatches("", []byte(content)), content)
	}
}

func Test_LangfusePublicKey_positive(t *testing.T) {
	for _, token := range []string{
		"pk-" + "lf-" + "0a1b2c3d-0a1b-0a1b-0a1b-0a1b2c3d4e5f",
	} {
		requireTokenMatches(t, LangfusePublicKey(), token)
	}
}

func Test_LangfusePublicKey_negative(t *testing.T) {
	for _, content := range []string{
		"pk-" + "lf-" + "0a1b2c3d-0a1b-0a1b-0a1b-0a1b2c3d4e5",
		"sk-" + "lf-" + "0a1b2c3d-0a1b-0a1b-0a1b-0a1b2c3d4e5f",
		"pk-lf-...",
	} {
		require.Empty(t, LangfusePublicKey().GetMatches("", []byte(content)), content)
	}
}
