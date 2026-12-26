// Package scan analiza workflows de GitHub Actions sin ejecutarlos.
package scan

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// Finding es un problema encontrado en una línea concreta.
type Finding struct {
	Rule     string   `json:"rule"`
	Severity Severity `json:"severity"`
	File     string   `json:"file"`
	Line     int      `json:"line"`
	Evidence string   `json:"evidence"`
	Note     string   `json:"note,omitempty"`
	Impact   *Impact  `json:"impact,omitempty"`
}

var (
	envRe  = regexp.MustCompile(`\benv\.([A-Za-z_][A-Za-z0-9_-]*)`)
	exprRe = regexp.MustCompile(`\$\{\{(.*?)\}\}`)
	// Campos del evento cuyo contenido escribe alguien de fuera.
	untrustedRe = regexp.MustCompile(`github\.head_ref\b|github\.event\.(` +
		`(issue|pull_request|discussion)\.(title|body)` +
		`|(comment|review|review_comment)\.body` +
		`|pull_request\.head\.(ref|label|repo\.default_branch)` +
		`|workflow_run\.(head_branch|display_title|head_commit\.(message|author\.(name|email)))` +
		`|head_commit\.(message|author\.(name|email))` +
		`|commits\b[^ }]*\.(message|author\.(name|email))` +
		`|pages\b[^ }]*\.page_name)`)
	headRefRe = regexp.MustCompile(`github\.head_ref|pull_request\.head\.|workflow_run\.head_|refs/pull/`)
	prFetchRe = regexp.MustCompile(`gh pr checkout|git (fetch|pull)[^\n]*(pull/|head_ref|head\.(ref|sha))`)
	dumpRe    = regexp.MustCompile(`(?i)toJSON\(\s*secrets\s*\)`)
	pipeRe    = regexp.MustCompile(`(curl|wget)\b[^\n|]*\|\s*(sudo\s+)?(ba|z)?sh\b`)
	shaRe     = regexp.MustCompile(`@[0-9a-f]{40}$|@sha256:[0-9a-f]{64}$`)
	credRe    = regexp.MustCompile(`gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,}|AKIA[0-9A-Z]{16}|-----BEGIN [A-Z ]*PRIVATE KEY-----`)
	ignoreRe  = regexp.MustCompile(`#\s*pipehawk:ignore\s+([A-Z0-9, ]+)`)
)

type scanner struct {
	file     string
	lines    []string
	triggers []string
	found    []Finding
	seen     map[string]bool
	tainted  map[string]bool // variables de env con datos externos

	resolve   Resolver
	producers map[string]bool
	inputs    map[string]bool // entradas contaminadas de la action que se sigue
	warnings  []string
	guard     bool   // el if: actual limita quién puede dispararlo
	note      string // contexto del próximo hallazgo
	current   *Impact
}

// File analiza un workflow suelto, sin seguir referencias.
func File(name string, data []byte) ([]Finding, error) {
	root, err := parse(name, data)
	if err != nil {
		return nil, err
	}
	s := newScanner(name, data)
	s.workflow(root)
	return s.done(), nil
}

func parse(name string, data []byte) (*yaml.Node, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	if len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, fmt.Errorf("%s: no parece un workflow ni una action", name)
	}
	return doc.Content[0], nil
}

func newScanner(name string, data []byte) *scanner {
	return &scanner{file: name, lines: strings.Split(string(data), "\n"), seen: map[string]bool{}, tainted: map[string]bool{}}
}

func (s *scanner) workflow(root *yaml.Node) {
	s.triggers = triggers(get(root, "on"))
	jobs := get(root, "jobs")
	s.permissions(root, jobs)
	s.taint(get(root, "env"))
	if jobs != nil && jobs.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(jobs.Content); i += 2 {
			job := resolve(jobs.Content[i+1])
			s.current = s.impact(jobs.Content[i].Value, root, job)
			s.job(job)
			if steps := get(job, "steps"); steps != nil {
				s.artifacts(root, steps)
			}
			s.current = nil
		}
	}
	s.walk(root, map[*yaml.Node]bool{})
}

func (s *scanner) done() []Finding {
	for i, l := range s.lines {
		if m := credRe.FindString(l); m != "" {
			// Nunca se copia la credencial completa al informe.
			s.add("GHA010", Critical, i+1, m[:8]+"…")
		}
	}
	sort.SliceStable(s.found, func(i, j int) bool { return s.found[i].Line < s.found[j].Line })
	return s.found
}

func (s *scanner) on(events ...string) bool {
	return slices.ContainsFunc(events, func(e string) bool { return slices.Contains(s.triggers, e) })
}

// privileged indica que el workflow corre con secretos y puede dispararlo alguien externo.
func (s *scanner) privileged() bool {
	return s.on("pull_request_target", "workflow_run", "issue_comment", "issues", "discussion", "discussion_comment")
}

func (s *scanner) add(rule string, sev Severity, line int, evidence string) {
	for _, n := range []int{line - 1, line - 2} { // la misma línea o la anterior
		if n >= 0 && n < len(s.lines) {
			if m := ignoreRe.FindStringSubmatch(s.lines[n]); m != nil && strings.Contains(m[1], rule) {
				return
			}
		}
	}
	note := s.note
	if s.guard && (rule == "GHA001" || rule == "GHA002" || rule == "GHA006") && sev > Medium {
		sev = Medium
		note = strings.TrimPrefix(note+"; un if: limita quién lo dispara", "; ")
	}
	key := fmt.Sprintf("%s:%d:%s:%s", rule, line, evidence, note)
	if s.seen[key] {
		return
	}
	s.seen[key] = true
	s.found = append(s.found, Finding{rule, sev, s.file, line, strings.TrimSpace(evidence), note, nil})
	if runsForeignCode[rule] {
		s.found[len(s.found)-1].Impact = s.current
	}
}

func (s *scanner) permissions(root, jobs *yaml.Node) {
	rootPerm := get(root, "permissions")
	all := []*yaml.Node{rootPerm}
	missing := false
	for _, job := range values(jobs) {
		p := get(job, "permissions")
		all = append(all, p)
		missing = missing || p == nil
	}
	for _, p := range all {
		if p != nil && p.Value == "write-all" {
			s.add("GHA003", High, p.Line, "permissions: write-all")
		}
	}
	if rootPerm == nil && missing {
		s.add("GHA003", Medium, 1, "sin bloque permissions")
	}
}

func (s *scanner) job(job *yaml.Node) {
	cond := get(job, "if")
	jobGuard := cond != nil && guarded(cond.Value)
	s.guard = jobGuard
	defer func() { s.guard = false }()
	if r := get(job, "runs-on"); r != nil && s.on("pull_request", "pull_request_target") {
		for _, n := range flatten(r) {
			if n.Value == "self-hosted" {
				s.add("GHA006", High, n.Line, "runs-on: self-hosted")
			}
		}
	}
	if sec := get(job, "secrets"); sec != nil && sec.Value == "inherit" {
		s.add("GHA005", Medium, sec.Line, "secrets: inherit")
	}
	s.uses(get(job, "uses"))
	if u := get(job, "uses"); u != nil {
		s.follow(u.Value, get(job, "with"), u.Line, 1, map[string]bool{})
	}

	steps := get(job, "steps")
	if steps == nil {
		return
	}
	risky := s.on("pull_request_target", "workflow_run", "issue_comment")
	outer := maps.Clone(s.tainted)
	defer func() { s.tainted = outer }()
	s.taint(get(job, "env"))
	inherited := maps.Clone(s.tainted)
	for _, step := range steps.Content {
		s.tainted = maps.Clone(inherited)
		s.taint(get(step, "env"))
		cond := get(step, "if")
		s.guard = jobGuard || (cond != nil && guarded(cond.Value))
		use := get(step, "uses")
		s.uses(use)
		with := get(step, "with")
		if use != nil {
			s.follow(use.Value, with, use.Line, 1, map[string]bool{})
		}
		if risky && use != nil && strings.HasPrefix(use.Value, "actions/checkout@") {
			for _, key := range []string{"ref", "repository"} {
				if v := get(with, key); v != nil && headRefRe.MatchString(v.Value) {
					s.add("GHA001", Critical, v.Line, key+": "+v.Value)
				}
			}
		}
		if run := get(step, "run"); run != nil {
			s.script(run)
			if risky {
				s.matches(run, prFetchRe, "GHA001", Critical)
			}
			s.matches(run, pipeRe, "GHA009", Low)
		}
		if use != nil && strings.HasPrefix(use.Value, "actions/github-script@") {
			if sc := get(with, "script"); sc != nil {
				s.script(sc)
			}
		}
	}
}

func (s *scanner) uses(n *yaml.Node) {
	if n == nil {
		return
	}
	if unpinned(n.Value) {
		s.add("GHA004", Medium, n.Line, "uses: "+n.Value)
	}
}

func unpinned(v string) bool {
	return !strings.HasPrefix(v, "./") && !strings.HasPrefix(v, "actions/") && !strings.HasPrefix(v, "github/") && !shaRe.MatchString(v)
}

func (s *scanner) severity() Severity {
	switch {
	case s.privileged():
		return Critical
	case !s.on("workflow_call", "workflow_dispatch"):
		// pull_request desde un fork y push tienen menos alcance para el atacante.
		return Medium
	}
	return High
}

// script busca datos externos interpolados dentro de código.
func (s *scanner) script(n *yaml.Node) {
	sev := s.severity()
	for _, m := range exprRe.FindAllStringSubmatchIndex(n.Value, -1) {
		expr := n.Value[m[2]:m[3]]
		if untrustedRe.MatchString(expr) || s.usesTainted(expr) {
			s.add("GHA002", sev, lineAt(n, m[0]), n.Value[m[0]:m[1]])
		}
	}
}

// taint recuerda qué variables de entorno reciben datos externos.
func (s *scanner) taint(env *yaml.Node) {
	if env == nil || env.Kind != yaml.MappingNode {
		return
	}
	for i := 0; i+1 < len(env.Content); i += 2 {
		name := env.Content[i].Value
		s.tainted[name] = untrustedRe.MatchString(resolve(env.Content[i+1]).Value)
	}
}

// usesTainted detecta ${{ env.X }}, que se interpola igual que el dato original.
func (s *scanner) usesTainted(expr string) bool {
	for _, m := range envRe.FindAllStringSubmatch(expr, -1) {
		if s.tainted[m[1]] {
			return true
		}
	}
	return false
}

func (s *scanner) matches(n *yaml.Node, re *regexp.Regexp, rule string, sev Severity) {
	for _, m := range re.FindAllStringIndex(n.Value, -1) {
		s.add(rule, sev, lineAt(n, m[0]), n.Value[m[0]:m[1]])
	}
}

// walk revisa valores que pueden aparecer en cualquier nivel del archivo.
func (s *scanner) walk(n *yaml.Node, done map[*yaml.Node]bool) {
	if n == nil || done[n] {
		return
	}
	done[n] = true
	if n.Kind == yaml.MappingNode {
		if v := get(n, "ACTIONS_ALLOW_UNSECURE_COMMANDS"); v != nil && v.Value == "true" {
			s.add("GHA008", High, v.Line, "ACTIONS_ALLOW_UNSECURE_COMMANDS: true")
		}
	}
	if n.Kind == yaml.ScalarNode {
		s.matches(n, dumpRe, "GHA007", High)
	}
	for _, c := range n.Content {
		s.walk(c, done)
	}
}

// lineAt traduce una posición dentro de un escalar a la línea del archivo.
func lineAt(n *yaml.Node, offset int) int {
	line := n.Line
	if n.Style&(yaml.LiteralStyle|yaml.FoldedStyle) != 0 {
		line++
	}
	return line + strings.Count(n.Value[:offset], "\n")
}

func resolve(n *yaml.Node) *yaml.Node {
	if n != nil && n.Kind == yaml.AliasNode {
		return n.Alias
	}
	return n
}

func get(n *yaml.Node, key string) *yaml.Node {
	n = resolve(n)
	if n == nil || n.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value == key {
			return resolve(n.Content[i+1])
		}
	}
	return nil
}

func values(n *yaml.Node) []*yaml.Node {
	var out []*yaml.Node
	if n != nil && n.Kind == yaml.MappingNode {
		for i := 1; i < len(n.Content); i += 2 {
			out = append(out, resolve(n.Content[i]))
		}
	}
	return out
}

func flatten(n *yaml.Node) []*yaml.Node {
	switch n.Kind {
	case yaml.ScalarNode:
		return []*yaml.Node{n}
	case yaml.SequenceNode:
		return n.Content
	}
	if l := get(n, "labels"); l != nil {
		return flatten(l)
	}
	return nil
}

func triggers(n *yaml.Node) []string {
	var out []string
	switch {
	case n == nil:
	case n.Kind == yaml.ScalarNode:
		out = []string{n.Value}
	case n.Kind == yaml.SequenceNode:
		for _, c := range n.Content {
			out = append(out, c.Value)
		}
	case n.Kind == yaml.MappingNode:
		for i := 0; i < len(n.Content); i += 2 {
			out = append(out, n.Content[i].Value)
		}
	}
	return out
}
