package interesting_file_names

import (
	"testing"

	"github.com/wahlflo/credentialer/pkg/interfaces"
)

func Test_terraform_state_positive(t *testing.T) {
	requireFindingForPath(t, "/infra/terraform.tfstate", "Terraform state", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	requireFindingForPath(t, "/infra/terraform.tfstate.backup", "Terraform state", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	requireFindingForPath(t, "/infra/prod.tfstate", "Terraform state", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
}

func Test_terraform_state_negative(t *testing.T) {
	requireNoFindingForPath(t, "/infra/main.tf")
	requireNoFindingForPath(t, "/src/tfstate.go")
	requireNoFindingForPath(t, "/infra/.terraform.tfstate.lock.info")
}
