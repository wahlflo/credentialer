package tokens

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"
	"github.com/wahlflo/credentialer/pkg/interfaces"
)

const jwtPatternName = "JSON Web Token (JWT)"

// now is replaceable in tests
var now = time.Now

func JsonWebToken() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern(jwtPatternName, interfaces.FindingSeverityLow, interfaces.FindingConfidenceHigh)
	pattern.AddKeywords("eyj")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile("eyJ[a-zA-Z0-9_-]{10,}\\.eyJ[a-zA-Z0-9_-]{10,}\\.[a-zA-Z0-9_-]{10,}"), 0)
	pattern.SetQualityCheck(qualityCheckJsonWebToken)
	return pattern
}

// qualityCheckJsonWebToken drops matches whose header and payload are not JSON objects and adds
// the issuer and the expiration date to the finding name, so that analysts can judge the relevance.
func qualityCheckJsonWebToken(originalFinding interfaces.Finding, _ interfaces.LoadedFile, _ interfaces.LlmConnector) interfaces.Finding {
	parts := strings.Split(originalFinding.GetValue(), ".")
	if len(parts) != 3 {
		return nil
	}
	var header map[string]interface{}
	if !decodeJwtPart(parts[0], &header) {
		return nil
	}
	if _, hasAlgorithm := header["alg"]; !hasAlgorithm {
		return nil
	}
	var payload map[string]interface{}
	if !decodeJwtPart(parts[1], &payload) {
		return nil
	}

	details := make([]string, 0, 2)
	if issuer, ok := payload["iss"].(string); ok && issuer != "" {
		details = append(details, "issuer: "+issuer)
	}
	if expiration, ok := payload["exp"].(float64); ok {
		expiresAt := time.Unix(int64(expiration), 0).UTC()
		detail := "expires: " + expiresAt.Format(time.RFC3339)
		if expiresAt.Before(now()) {
			detail += " (expired)"
		}
		details = append(details, detail)
	}

	name := jwtPatternName
	if len(details) > 0 {
		name = fmt.Sprintf("%s [%s]", jwtPatternName, strings.Join(details, ", "))
	}
	return interfaces.FindingInstance{
		File:                    originalFinding.GetFile(),
		Name:                    name,
		Value:                   originalFinding.GetValue(),
		ContainsValue:           originalFinding.GetContainsValue(),
		IsCompleteFileImportant: originalFinding.GetIsCompleteFileImportant(),
		Severity:                originalFinding.GetSeverity(),
		Confidence:              originalFinding.GetConfidence(),
	}
}

func decodeJwtPart(part string, target *map[string]interface{}) bool {
	decoded, err := base64.RawURLEncoding.DecodeString(part)
	if err != nil {
		return false
	}
	return json.Unmarshal(decoded, target) == nil && *target != nil
}
