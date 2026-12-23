package tokens

import (
	"github.com/stretchr/testify/require"
	"testing"
)

func Test_pypi_token(t *testing.T) {
	testContent := `
pypi-ASioasdfmkasdhusd89sd09ikasdasd
`
	pattern := PyPiAuthenticationToken()
	matches := pattern.GetMatches("", []byte(testContent))
	require.Equal(t, 1, len(matches))
	require.Equal(t, "pypi-ASioasdfmkasdhusd89sd09ikasdasd", matches[0])
}

func Test_pypi_token_with_dash_and_underscore(t *testing.T) {
	// PyPI tokens are base64url encoded macaroons and may contain '-' and '_'
	token := "pypi-AgEIcHlwaS5vcmc" + "CJGFi-cd_ef12345678"
	matches := PyPiAuthenticationToken().GetMatches("", []byte("password = "+token+"\n"))
	require.Equal(t, []string{token}, matches)
}

func Test_pypi_token_no_special_characters(t *testing.T) {
	// [a-zA-z] also matched [ \ ] ^ and ` (issue #26), so the whole string was reported as token
	matches := PyPiAuthenticationToken().GetMatches("", []byte("pypi-abc^def`ghi\n"))
	require.Equal(t, []string{"pypi-abc"}, matches)
}
