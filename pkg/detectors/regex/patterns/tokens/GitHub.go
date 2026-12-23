package tokens

import (
	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"
	"github.com/wahlflo/credentialer/pkg/interfaces"
	"regexp"
)

func GitHubPersonalAccessToken() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("GitHub - Personal Access Token", interfaces.FindingPriorityHigh)
	pattern.AddKeywords("ghp_")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile("ghp_[a-zA-Z0-9]{36}"), 0)
	pattern.SetQualityCheck(qualityCheckGitHubChecksum)
	return pattern
}

func GitHubOAuthAccessToken() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("GitHub - OAuth Access Token", interfaces.FindingPriorityHigh)
	pattern.AddKeywords("gho_")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile("gho_[a-zA-Z0-9]{36}"), 0)
	pattern.SetQualityCheck(qualityCheckGitHubChecksum)
	return pattern
}

func GitHubAppUserToServerToken() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("GitHub - App user-to-server Token", interfaces.FindingPriorityHigh)
	pattern.AddKeywords("ghu_")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile("ghu_[a-zA-Z0-9]{36}"), 0)
	pattern.SetQualityCheck(qualityCheckGitHubChecksum)
	return pattern
}

func GitHubServerToServerToken() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("GitHub - App server-to-server Token", interfaces.FindingPriorityHigh)
	pattern.AddKeywords("ghs_")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile("ghs_[a-zA-Z0-9]{36}"), 0)
	pattern.SetQualityCheck(qualityCheckGitHubChecksum)
	return pattern
}

func GitHubAppRefreshToken() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("GitHub - App refresh token", interfaces.FindingPriorityHigh)
	pattern.AddKeywords("ghr_")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile("ghr_[a-zA-Z0-9]{36}"), 0)
	pattern.SetQualityCheck(qualityCheckGitHubChecksum)
	return pattern
}

func GitHubFineGrainedPersonalAccessToken() patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern("GitHub - Fine-grained Personal Access Token", interfaces.FindingPriorityHigh)
	pattern.AddKeywords("github_pat_")
	pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile("github_pat_[a-zA-Z0-9]{22}_[a-zA-Z0-9]{59}"), 0)
	return pattern
}
