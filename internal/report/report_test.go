package report

import (
	"bytes"
	"strings"
	"testing"

	"github.com/Juan1913/pipehawk-github-actions-scanner/internal/scan"
)

func TestInformeNoDejaInyectarMarkdown(t *testing.T) {
	var out bytes.Buffer
	f := scan.Finding{Rule: "GHA002", Severity: scan.High, File: "w.yml", Line: 3,
		Evidence: "`<img src=x>`\"]", Impact: &scan.Impact{Job: "a\"]\n```", Events: []string{"issues"}, Secrets: []string{"TOKEN"}}}
	if err := Markdown(&out, []scan.Finding{f}, 1); err != nil {
		t.Fatal(err)
	}
	s := out.String()
	if strings.Contains(s, "<img") || strings.Count(s, "```") != 2 || !strings.Contains(s, "secreto TOKEN") {
		t.Fatal(s)
	}
}
