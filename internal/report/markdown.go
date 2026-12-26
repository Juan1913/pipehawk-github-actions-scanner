package report

import (
	"fmt"
	"io"
	"strings"
	"unicode"

	"github.com/Juan1913/pipehawk-github-actions-scanner/internal/scan"
)

// safe deja solo texto inofensivo: el contenido viene de workflows ajenos y
// acaba dentro de Markdown y de diagramas.
func safe(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || strings.ContainsRune(" ._-/:${}()=+,@«»…", r) {
			return r
		}
		return ' '
	}, s)
}

// Markdown escribe un informe de auditoría listo para compartir.
func Markdown(w io.Writer, found []scan.Finding, files int) error {
	var b strings.Builder
	count := map[scan.Severity]int{}
	for _, f := range found {
		count[f.Severity]++
	}
	fmt.Fprintf(&b, "# Auditoría de GitHub Actions\n\nWorkflows revisados: %d. Hallazgos: %d.\n\n", files, len(found))
	b.WriteString("| Critical | High | Medium | Low |\n|---|---|---|---|\n")
	fmt.Fprintf(&b, "| %d | %d | %d | %d |\n", count[scan.Critical], count[scan.High], count[scan.Medium], count[scan.Low])

	// Primero lo grave.
	n := 0
	for sev := scan.Critical; sev >= scan.Low; sev-- {
		for _, f := range found {
			if f.Severity != sev {
				continue
			}
			n++
			r, _ := scan.Lookup(f.Rule)
			fmt.Fprintf(&b, "\n## %d. %s (%s, %s)\n\n", n, r.Title, f.Rule, f.Severity)
			fmt.Fprintf(&b, "**Dónde:** `%s`, línea %d\n\n**Evidencia:** `%s`\n\n", safe(f.File), f.Line, safe(f.Evidence))
			if f.Note != "" {
				fmt.Fprintf(&b, "%s\n\n", safe(f.Note))
			}
			fmt.Fprintf(&b, "**Riesgo:** %s\n\n", r.Attack)
			if im := f.Impact; im != nil {
				assets := im.Assets()
				if len(assets) == 0 {
					assets = []string{"solo el runner: sin secretos ni escritura"}
				}
				fmt.Fprintf(&b, "```mermaid\nflowchart LR\n  A[\"evento: %s\"] --> B[\"job: %s\"]\n", safe(strings.Join(im.Events, ", ")), safe(im.Job))
				for i, a := range assets {
					fmt.Fprintf(&b, "  B --> C%d[\"%s\"]\n", i, safe(a))
				}
				b.WriteString("```\n\n")
			}
			fmt.Fprintf(&b, "**Corrección:** %s\n", r.Fix)
		}
	}
	_, err := io.WriteString(w, b.String())
	return err
}
