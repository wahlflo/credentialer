package tokens

import (
	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"
	"github.com/wahlflo/credentialer/pkg/interfaces"
	"regexp"
)

func GitHubPersonalAccessToken() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("GitHub - Personal Access Token", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	pattern.AddKeywords("ghp_")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile("ghp_[a-zA-Z0-9]{36,251}"), 0)
	pattern.SetQualityCheck(qualityCheckGitHubChecksum)
	return pattern
}

func GitHubOAuthAccessToken() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("GitHub - OAuth Access Token", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	pattern.AddKeywords("gho_")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile("gho_[a-zA-Z0-9]{36,251}"), 0)
	pattern.SetQualityCheck(qualityCheckGitHubChecksum)
	return pattern
}

func GitHubAppUserToServerToken() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("GitHub - App user-to-server Token", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	pattern.AddKeywords("ghu_")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile("ghu_[a-zA-Z0-9]{36,251}"), 0)
	pattern.SetQualityCheck(qualityCheckGitHubChecksum)
	return pattern
}

func GitHubServerToServerToken() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("GitHub - App server-to-server Token", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	pattern.AddKeywords("ghs_")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile("ghs_[a-zA-Z0-9]{36,251}"), 0)
	// stateless installation tokens (ghs_<APPID>_<JWT>), rolled out since April 2026
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile("ghs_[a-zA-Z0-9]+_eyJ[a-zA-Z0-9_-]+\\.[a-zA-Z0-9_-]+\\.[a-zA-Z0-9_-]+"), 0)
	pattern.SetQualityCheck(qualityCheckGitHubChecksum)
	return pattern
}

func GitHubAppRefreshToken() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("GitHub - App refresh token", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	pattern.AddKeywords("ghr_")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile("ghr_[a-zA-Z0-9]{36,251}"), 0)
	pattern.SetQualityCheck(qualityCheckGitHubChecksum)
	return pattern
}

func GitHubFineGrainedPersonalAccessToken() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("GitHub - Fine-grained Personal Access Token", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	pattern.AddKeywords("github_pat_")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile("github_pat_[a-zA-Z0-9_]{82,244}"), 0)
	return pattern
}
