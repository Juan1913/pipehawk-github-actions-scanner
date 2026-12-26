package scan

// Settings es la configuración de Actions de un repositorio.
type Settings struct {
	DefaultPermissions string `json:"default_workflow_permissions"`
	CanApprovePR       bool   `json:"can_approve_pull_request_reviews"`
	AllowedActions     string `json:"allowed_actions"`
	SHAPinning         bool   `json:"sha_pinning_required"`
	ForkApproval       string `json:"approval_policy"` // vacío en repos privados
}

// Check convierte la configuración débil en hallazgos.
func (c Settings) Check(repo string) []Finding {
	var out []Finding
	add := func(rule string, sev Severity, evidence string) {
		out = append(out, Finding{Rule: rule, Severity: sev, File: "settings:" + repo, Evidence: evidence})
	}
	if c.DefaultPermissions == "write" {
		add("GHA012", High, "default_workflow_permissions: write")
	}
	if c.CanApprovePR {
		add("GHA013", High, "can_approve_pull_request_reviews: true")
	}
	if c.ForkApproval == "first_time_contributors_new_to_github" {
		add("GHA014", Medium, "approval_policy: "+c.ForkApproval)
	}
	if c.AllowedActions == "all" && !c.SHAPinning {
		add("GHA015", Low, "allowed_actions: all, sha_pinning_required: false")
	}
	return out
}
