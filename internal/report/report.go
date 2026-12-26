// Package report presenta los hallazgos en texto, JSON o SARIF.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode"

	"github.com/Juan1913/pipehawk-github-actions-scanner/internal/scan"
)

var colors = map[scan.Severity]string{scan.Critical: "1;41;97", scan.High: "1;31", scan.Medium: "1;33", scan.Low: "36"}

// clean evita que un workflow ajeno inyecte secuencias de escape en la terminal.
func clean(s string) string {
	if strings.ContainsFunc(s, func(r rune) bool { return !unicode.IsPrint(r) }) {
		return strconv.Quote(s)
	}
	return s
}

// Text escribe el informe para una persona.
func Text(w io.Writer, found []scan.Finding, files int, color bool) {
	paint := func(code, s string) string {
		if !color {
			return s
		}
		return "\033[" + code + "m" + s + "\033[0m"
	}
	count := map[scan.Severity]int{}
	for _, f := range found {
		count[f.Severity]++
		r, _ := scan.Lookup(f.Rule)
		fmt.Fprintf(w, "%s  %s  %s\n", paint(colors[f.Severity], fmt.Sprintf("%-8s", strings.ToUpper(f.Severity.String()))), f.Rule, r.Title)
		where := clean(f.File)
		if f.Line > 0 {
			where += ":" + strconv.Itoa(f.Line)
		}
		fmt.Fprintf(w, "          %s\n          %s\n", where, paint("2", clean(f.Evidence)))
		if f.Note != "" {
			fmt.Fprintf(w, "          %s\n", clean(f.Note))
		}
		if f.Impact != nil && len(f.Impact.Assets()) > 0 {
			fmt.Fprintf(w, "          en juego: %s\n", clean(strings.Join(f.Impact.Assets(), ", ")))
		}
		fmt.Fprintln(w)
	}
	fmt.Fprintf(w, "Archivos revisados: %d. Hallazgos: %d (critical %d, high %d, medium %d, low %d)\n",
		files, len(found), count[scan.Critical], count[scan.High], count[scan.Medium], count[scan.Low])
	if len(found) > 0 {
		fmt.Fprintln(w, "Detalle de una regla: pipehawk explain "+found[0].Rule)
	}
}

// JSON escribe los hallazgos como una lista.
func JSON(w io.Writer, found []scan.Finding) error {
	if found == nil {
		found = []scan.Finding{}
	}
	e := json.NewEncoder(w)
	e.SetIndent("", "  ")
	return e.Encode(found)
}

// SARIF produce el formato que entiende la pestaña Security de GitHub.
func SARIF(w io.Writer, found []scan.Finding, version string) error {
	type m = map[string]any
	levels := map[scan.Severity]string{scan.Critical: "error", scan.High: "error", scan.Medium: "warning", scan.Low: "note"}
	rules := []m{}
	// GitHub ordena las alertas con esta nota de 0 a 10.
	scores := map[string]scan.Severity{}
	for _, x := range found {
		scores[x.Rule] = max(scores[x.Rule], x.Severity)
	}
	score := map[scan.Severity]string{scan.Critical: "9.5", scan.High: "8.0", scan.Medium: "5.5", scan.Low: "3.0"}
	for _, r := range scan.Rules {
		props := m{"tags": []string{"security"}}
		if sev, ok := scores[r.ID]; ok {
			props["security-severity"] = score[sev]
		}
		rules = append(rules, m{"id": r.ID, "shortDescription": m{"text": r.Title}, "fullDescription": m{"text": r.Attack}, "help": m{"text": r.Fix}, "properties": props})
	}
	results := []m{}
	for _, f := range found {
		r, _ := scan.Lookup(f.Rule)
		uri, line := f.File, f.Line
		if line == 0 { // configuración del repo: SARIF exige un archivo
			uri, line = ".github", 1
		}
		results = append(results, m{
			"ruleId": f.Rule, "level": levels[f.Severity],
			"message": m{"text": strings.TrimSuffix(r.Title+": "+f.Evidence+" ("+f.Note+")", " ()")},
			"locations": []m{{"physicalLocation": m{
				"artifactLocation": m{"uri": uri}, "region": m{"startLine": line}}}},
		})
	}
	return json.NewEncoder(w).Encode(m{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
		"runs": []m{{"tool": m{"driver": m{"name": "pipehawk", "version": version, "rules": rules}}, "results": results}},
	})
}
