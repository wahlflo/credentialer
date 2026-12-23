package tokens

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func Test_AmazonMarketingServicesAuthToken_positive(t *testing.T) {
	token := "amzn.mws." + "4ea38b7b-f563-7709-4bae-87aeaadc63f6"
	content := "MWS_AUTH_TOKEN=" + token + "\n"
	matches := AmazonMarketingServicesAuthToken().GetMatches("", []byte(content))
	require.Equal(t, []string{token}, matches)
}

func Test_AmazonMarketingServicesAuthToken_at_start_and_end_of_file(t *testing.T) {
	token := "amzn.mws." + "4ea38b7b-f563-7709-4bae-87aeaadc63f6"
	matches := AmazonMarketingServicesAuthToken().GetMatches("", []byte(token))
	require.Equal(t, []string{token}, matches)
}

func Test_AmazonMarketingServicesAuthToken_negative(t *testing.T) {
	content := `
amzn.mws.4ea38b7b-f563-7709-4bae-87aeaadc63f      too short
amzn.mws.4ea38b7b-f563-7709-4bae-87aeaadc63fz     no hex
amznXmwsX4ea38b7b-f563-7709-4bae-87aeaadc63f6     dots are not wildcards
amzn.mws.4EA38B7B-F563-7709-4BAE-87AEAADC63F6     upper case
`
	matches := AmazonMarketingServicesAuthToken().GetMatches("", []byte(content))
	require.Empty(t, matches)
}
