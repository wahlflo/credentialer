package tokens

import (
	"encoding/base64"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/wahlflo/credentialer/pkg/interfaces"
)

func encodeJwt(header string, payload string) string {
	encode := base64.RawURLEncoding.EncodeToString
	return encode([]byte(header)) + "." + encode([]byte(payload)) + "." + "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
}

func checkJwt(token string) interfaces.Finding {
	finding := interfaces.FindingInstance{Name: jwtPatternName, Value: token, ContainsValue: true, Severity: interfaces.FindingSeverityLow, Confidence: interfaces.FindingConfidenceHigh}
	return JsonWebToken().PerformQualityCheck(finding, nil, nil)
}

func Test_JsonWebToken_matches(t *testing.T) {
	token := encodeJwt(`{"alg":"HS256","typ":"JWT"}`, `{"sub":"1234567890","name":"John Doe"}`)
	for _, content := range []string{token, "Authorization: Bearer " + token + "\r\n", `{"token":"` + token + `"}`} {
		require.Equal(t, []string{token}, JsonWebToken().GetMatches("", []byte(content)), content)
	}
}

func Test_JsonWebToken_no_match(t *testing.T) {
	token := encodeJwt(`{"alg":"HS256","typ":"JWT"}`, `{"sub":"1234567890","name":"John Doe"}`)
	for _, content := range []string{
		"x" + token,
		"eyJhbGciOiJIUzI1NiJ9",               // header only
		"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIx.", // no signature
		"eyJ.eyJ.abc",
	} {
		require.Empty(t, JsonWebToken().GetMatches("", []byte(content)), content)
	}
}

func Test_JsonWebToken_priority_is_low(t *testing.T) {
	require.Equal(t, interfaces.FindingSeverityLow, JsonWebToken().GetSeverity())
	require.Equal(t, interfaces.FindingConfidenceHigh, JsonWebToken().GetConfidence())
}

func Test_JsonWebToken_quality_check_without_details(t *testing.T) {
	finding := checkJwt(encodeJwt(`{"alg":"HS256","typ":"JWT"}`, `{"sub":"1234567890"}`))
	require.NotNil(t, finding)
	require.Equal(t, "JSON Web Token (JWT)", finding.GetName())
	require.Equal(t, interfaces.FindingSeverityLow, finding.GetSeverity())
	require.Equal(t, interfaces.FindingConfidenceHigh, finding.GetConfidence())
}

func Test_JsonWebToken_quality_check_adds_issuer_and_expiration(t *testing.T) {
	defer func() { now = time.Now }()
	now = func() time.Time { return time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC) }

	expired := checkJwt(encodeJwt(`{"alg":"RS256"}`, `{"iss":"https://login.example.com","exp":1700000000}`))
	require.Equal(t, "JSON Web Token (JWT) [issuer: https://login.example.com, expires: 2023-11-14T22:13:20Z (expired)]", expired.GetName())

	valid := checkJwt(encodeJwt(`{"alg":"RS256"}`, `{"exp":1900000000}`))
	require.Equal(t, "JSON Web Token (JWT) [expires: 2030-03-17T17:46:40Z]", valid.GetName())
}

func Test_JsonWebToken_quality_check_drops_invalid_tokens(t *testing.T) {
	encode := base64.RawURLEncoding.EncodeToString
	signature := ".SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
	for _, token := range []string{
		encodeJwt(`{"typ":"JWT"}`, `{"sub":"1"}`),       // header without algorithm
		encodeJwt(`{"alg":"HS256"}`, `not json at all`), // payload is not JSON
		encodeJwt(`{"alg":"HS256"}`, `[1,2,3]`),         // payload is not an object
		encodeJwt(`{"alg":"HS256"}`, `null`),
		"eyJ" + "!!!invalid" + "." + encode([]byte(`{"sub":"1"}`)) + signature, // header is not base64
		"eyJhbGciOiJIUzI1NiJ9" + signature,                                     // only two parts
	} {
		require.Nil(t, checkJwt(token), token)
	}
}
