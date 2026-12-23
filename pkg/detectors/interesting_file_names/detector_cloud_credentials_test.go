package interesting_file_names

import (
	"testing"

	"github.com/wahlflo/credentialer/pkg/interfaces"
)

func Test_cloud_and_container_credential_files_positive(t *testing.T) {
	requireFindingForPath(t, "/home/user/.aws/credentials", "AWS credentials", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	requireFindingForPath(t, "C:/Users/user/.aws/credentials", "AWS credentials", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	requireFindingForPath(t, "/home/user/.docker/config.json", "Docker client", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceMedium)
	requireFindingForPath(t, "/home/user/.kube/config", "kubeconfig", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	requireFindingForPath(t, "/home/user/.config/gcloud/application_default_credentials.json", "Google Cloud SDK", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	requireFindingForPath(t, "C:/Users/user/AppData/Roaming/gcloud/credentials.db", "Google Cloud SDK", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
}

func Test_cloud_and_container_credential_files_negative(t *testing.T) {
	requireNoFindingForPath(t, "/repo/aws/credentials")
	requireNoFindingForPath(t, "/repo/docs/.aws/credentials.md")
	requireNoFindingForPath(t, "/repo/config.json")
	requireNoFindingForPath(t, "/repo/kube/config")
	requireNoFindingForPath(t, "/repo/.kube/config.yaml")
}
