package tokens

import (
	"hash/crc32"

	"github.com/wahlflo/credentialer/pkg/interfaces"
)

const base62Alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

// classic GitHub tokens: 4 characters prefix (e.g. "ghp_") + 30 characters entropy + 6 characters checksum
const (
	gitHubTokenPrefixLength  = 4
	gitHubTokenEntropyLength = 30
	gitHubChecksumLength     = 6
)

// hasValidGitHubChecksum validates the checksum of classic GitHub tokens (ghp_, gho_, ghu_, ghs_, ghr_).
// The last 6 characters are the CRC32 (IEEE) checksum of the 30 characters entropy part,
// encoded in base62 and left padded with '0'.
// See https://github.blog/engineering/platform-security/behind-githubs-new-authentication-token-formats/
func hasValidGitHubChecksum(token string) bool {
	if len(token) != gitHubTokenPrefixLength+gitHubTokenEntropyLength+gitHubChecksumLength {
		return false
	}
	entropy := token[gitHubTokenPrefixLength : gitHubTokenPrefixLength+gitHubTokenEntropyLength]
	checksum := token[gitHubTokenPrefixLength+gitHubTokenEntropyLength:]
	return encodeBase62(crc32.ChecksumIEEE([]byte(entropy)), gitHubChecksumLength) == checksum
}

// encodeBase62 encodes the value in base62, left padded with '0' to the given width
func encodeBase62(value uint32, width int) string {
	result := make([]byte, width)
	for i := width - 1; i >= 0; i-- {
		result[i] = base62Alphabet[value%62]
		value /= 62
	}
	return string(result)
}

// qualityCheckGitHubChecksum lowers the priority of tokens with an invalid checksum, which are
// placeholders or fake tokens (e.g. in documentation or tests). They are not dropped, in case
// GitHub changes the token format.
func qualityCheckGitHubChecksum(originalFinding interfaces.Finding, _ interfaces.LoadedFile, _ interfaces.LlmConnector) interfaces.Finding {
	if hasValidGitHubChecksum(originalFinding.GetValue()) {
		return originalFinding
	}
	return interfaces.FindingInstance{
		File:                    originalFinding.GetFile(),
		Name:                    originalFinding.GetName() + " (invalid checksum, probably a placeholder)",
		Value:                   originalFinding.GetValue(),
		ContainsValue:           originalFinding.GetContainsValue(),
		IsCompleteFileImportant: originalFinding.GetIsCompleteFileImportant(),
		Priority:                interfaces.FindingPriorityLow,
	}
}
