package tokens

import (
	"regexp"

	"github.com/wahlflo/credentialer/pkg/detectors/regex/patterns"
	"github.com/wahlflo/credentialer/pkg/interfaces"
)

// GitLab documents the prefixes of its tokens (https://docs.gitlab.com/security/tokens/#token-prefixes)
// but neither their length nor their character set. Newer (routable) tokens contain dots.
const gitLabTokenBody = "[0-9a-zA-Z_-]{20,}(?:\\.[0-9a-zA-Z_-]+)*"

func newGitLabToken(name string, priority interfaces.FindingPriority, prefixes ...string) patterns.Pattern {
	pattern := patterns.NewSimpleRegexPattern(name, priority)
	pattern.AddKeywords(prefixes...)
	for _, prefix := range prefixes {
		pattern.AddRegexPatternWithWordBoundaries(regexp.MustCompile(regexp.QuoteMeta(prefix)+gitLabTokenBody), 0)
	}
	return pattern
}

// GitLabPersonalAccessToken also covers impersonation, project and group access tokens.
func GitLabPersonalAccessToken() patterns.Pattern {
	return newGitLabToken("GitLab - Personal Access Tokens", interfaces.FindingPriorityHigh, "glpat-")
}

// GitLabJobToken uses the prefix "gljob-", which is not documented (CI/CD job tokens use "glcbt-").
func GitLabJobToken() patterns.Pattern {
	return newGitLabToken("GitLab - CI/CD Job Token", interfaces.FindingPriorityHigh, "gljob-")
}

// GitLabRunnerAuthenticationToken uses "glrtr-" if the runner was created with a registration token.
func GitLabRunnerAuthenticationToken() patterns.Pattern {
	return newGitLabToken("GitLab - Runner Authentication Token", interfaces.FindingPriorityHigh, "glrt-", "glrtr-")
}

// GitLabRunnerRegistrationToken detects the deprecated runner registration tokens (not documented).
func GitLabRunnerRegistrationToken() patterns.Pattern {
	return newGitLabToken("GitLab - Runner Registration Token", interfaces.FindingPriorityHigh, "GR1348941")
}

func GitLabDeployToken() patterns.Pattern {
	return newGitLabToken("GitLab - Deploy Token", interfaces.FindingPriorityHigh, "gldt-")
}

func GitLabFeedToken() patterns.Pattern {
	return newGitLabToken("GitLab - Feed Token", interfaces.FindingPriorityHigh, "glft-")
}

func GitLabScimOAuthToken() patterns.Pattern {
	return newGitLabToken("GitLab - SCIM OAuth Token", interfaces.FindingPriorityHigh, "glsoat-")
}

func GitLabPipelineTriggerToken() patterns.Pattern {
	return newGitLabToken("GitLab - Pipeline Trigger Token", interfaces.FindingPriorityHigh, "glptt-")
}

func GitLabCiBuildToken() patterns.Pattern {
	return newGitLabToken("GitLab - CI Build Token", interfaces.FindingPriorityHigh, "glcbt-")
}

func GitLabOAuthApplicationSecret() patterns.Pattern {
	return newGitLabToken("GitLab - OAuth Application Secret", interfaces.FindingPriorityHigh, "gloas-")
}

func GitLabJobScopedRunnerToken() patterns.Pattern {
	return newGitLabToken("GitLab - Job-scoped Runner Token", interfaces.FindingPriorityHigh, "gljsrt-")
}

func GitLabIncomingMailToken() patterns.Pattern {
	return newGitLabToken("GitLab - Incoming Mail Token", interfaces.FindingPriorityHigh, "glimt-")
}

func GitLabAgentForKubernetesToken() patterns.Pattern {
	return newGitLabToken("GitLab - Agent for Kubernetes Token", interfaces.FindingPriorityHigh, "glagent-")
}

func GitLabWorkspaceToken() patterns.Pattern {
	return newGitLabToken("GitLab - Workspace Token", interfaces.FindingPriorityHigh, "glwt-")
}

// GitLabFeatureFlagsClientToken has priority medium, as the token is used in client applications.
func GitLabFeatureFlagsClientToken() patterns.Pattern {
	return newGitLabToken("GitLab - Feature Flags Client Token", interfaces.FindingPriorityMedium, "glffct-")
}

func GitLabHealthCheckAccessToken() patterns.Pattern {
	return newGitLabToken("GitLab - Health Check Access Token", interfaces.FindingPriorityHigh, "glhcat-")
}
