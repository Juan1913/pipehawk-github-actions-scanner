package scan

import (
	"regexp"
	"strings"
)

// Solo se reconocen condiciones que de verdad limitan quién dispara el job.
// Los filtros por etiqueta no cuentan (el PR puede cambiar después de
// etiquetarlo) y los de bots tampoco (github.actor se puede suplantar).
var guards = []*regexp.Regexp{
	regexp.MustCompile(`^github\.event\.pull_request\.head\.repo\.full_name == github\.repository$`),
	regexp.MustCompile(`^github\.repository == github\.event\.pull_request\.head\.repo\.full_name$`),
	regexp.MustCompile(`^(!github\.event\.pull_request\.head\.repo\.fork|github\.event\.pull_request\.head\.repo\.fork == false)$`),
	regexp.MustCompile(`^github\.event\.\w+\.author_association == '(OWNER|MEMBER|COLLABORATOR)'$`),
	regexp.MustCompile(`^contains\(fromJSON\('\[( ?"(OWNER|MEMBER|COLLABORATOR)",?)+\]'\), github\.event\.\w+\.author_association\)$`),
	regexp.MustCompile(`^(github\.actor|github\.event\.sender\.login) == '[A-Za-z0-9-]+'$`),
}

// guarded indica si un if: restringe la ejecución a gente de confianza.
// Ante la duda responde que no.
func guarded(cond string) bool {
	cond = strings.TrimSpace(cond)
	cond = strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(cond, "${{"), "}}"))
	if cond == "" || strings.Contains(cond, "||") {
		return false
	}
	for _, term := range strings.Split(cond, "&&") {
		term = strings.Join(strings.Fields(term), " ")
		for _, g := range guards {
			if g.MatchString(term) {
				return true
			}
		}
	}
	return false
}
