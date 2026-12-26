package scan

import (
	"fmt"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

// Resolver devuelve el action.yml o el workflow al que apunta un uses:.
// Devuelve nil sin error cuando esa referencia no se debe seguir.
type Resolver func(ref string) ([]byte, error)

// Result es el análisis de un proyecto completo.
type Result struct {
	Findings []Finding
	Scanned  int
	Warnings []string // referencias que no se pudieron seguir
	Errors   []error  // workflows ilegibles
}

const maxDepth = 3

var (
	inputRe    = regexp.MustCompile(`\binputs\.([A-Za-z_][A-Za-z0-9_-]*)`)
	downloadRe = regexp.MustCompile(`gh run download|downloadArtifact`)
	envFileRe  = regexp.MustCompile(`GITHUB_(ENV|OUTPUT|PATH)`)
	readFileRe = regexp.MustCompile(`\$\(\s*(cat|head|jq|<)|\b(cat|jq)\b[^\n]*>>`)
	execRe     = regexp.MustCompile(`(?m)(^|[;&|]\s*)(bash|sh|source|python3?|node)\s+\S|chmod \+x|(^|[;&|]\s*)(\./|make\b|npm (ci|install|run)\b)`)
)

// Project analiza todos los workflows juntos y sigue las actions que usan.
func Project(files map[string][]byte, resolve Resolver) Result {
	var res Result
	resolve = cached(resolve)
	producers := map[string]bool{} // workflows de pull_request que suben artefactos
	docs := map[string]*yaml.Node{}
	for _, name := range slices.Sorted(maps.Keys(files)) {
		root, err := parse(name, files[name])
		if err != nil {
			res.Errors = append(res.Errors, err)
			continue
		}
		docs[name] = root
		if slices.Contains(triggers(get(root, "on")), "pull_request") && usesUpload(root) {
			producers[path.Base(name)] = true
			if n := get(root, "name"); n != nil {
				producers[n.Value] = true
			}
		}
	}
	for _, name := range slices.Sorted(maps.Keys(docs)) {
		s := newScanner(name, files[name])
		s.resolve, s.producers = resolve, producers
		s.workflow(docs[name])
		res.Findings = append(res.Findings, s.done()...)
		res.Warnings = append(res.Warnings, s.warnings...)
		res.Scanned++
	}
	slices.Sort(res.Warnings)
	res.Warnings = slices.Compact(res.Warnings)
	return res
}

// cached evita descargar la misma action una vez por cada paso que la usa.
func cached(next Resolver) Resolver {
	if next == nil {
		return nil
	}
	type answer struct {
		data []byte
		err  error
	}
	known := map[string]answer{}
	return func(ref string) ([]byte, error) {
		a, ok := known[ref]
		if !ok {
			a.data, a.err = next(ref)
			known[ref] = a
		}
		return a.data, a.err
	}
}

func usesUpload(root *yaml.Node) bool {
	for _, job := range values(get(root, "jobs")) {
		if steps := get(job, "steps"); steps != nil {
			for _, st := range steps.Content {
				if u := get(st, "uses"); u != nil && strings.HasPrefix(u.Value, "actions/upload-artifact@") {
					return true
				}
			}
		}
	}
	return false
}

// artifacts detecta el salto de un PR sin privilegios a un workflow_run que
// confía en lo que ese PR dejó en un artefacto.
func (s *scanner) artifacts(root, steps *yaml.Node) {
	if !s.on("workflow_run") {
		return
	}
	source := ""
	if w := get(get(get(root, "on"), "workflow_run"), "workflows"); w != nil {
		for _, n := range flatten(w) {
			if s.producers[n.Value] {
				source = "el artefacto lo genera el workflow de PR «" + n.Value + "»"
			}
		}
	}
	downloaded, dir := 0, ""
	for _, st := range steps.Content {
		use, run := get(st, "uses"), get(st, "run")
		script := get(get(st, "with"), "script")
		switch {
		case use != nil && (strings.HasPrefix(use.Value, "dawidd6/action-download-artifact@") ||
			strings.HasPrefix(use.Value, "actions/download-artifact@") && get(get(st, "with"), "run-id") != nil):
			downloaded = use.Line
			if p := get(get(st, "with"), "path"); p != nil {
				dir = strings.TrimSuffix(strings.TrimPrefix(p.Value, "./"), "/")
			}
		case script != nil && downloadRe.MatchString(script.Value):
			downloaded = script.Line
		case run != nil && downloadRe.MatchString(run.Value):
			downloaded = run.Line
		}
		if downloaded == 0 || run == nil {
			continue
		}
		poisons := envFileRe.MatchString(run.Value) && readFileRe.MatchString(run.Value)
		if poisons || runsDownloaded(run.Value, dir) {
			s.note = source
			s.add("GHA011", Critical, run.Line, "se ejecuta o se carga contenido del artefacto descargado")
			s.note = ""
			return
		}
	}
	if downloaded > 0 && source != "" {
		s.note = source
		s.add("GHA011", Medium, downloaded, "workflow_run descarga un artefacto de un PR: revisa cómo lo usa")
		s.note = ""
	}
}

// runsDownloaded indica si el script ejecuta algo que vino en el artefacto.
// Con el artefacto en su propia carpeta, pasarla como argumento a un script del
// repositorio es leer datos, no ejecutarlos.
func runsDownloaded(script, dir string) bool {
	if dir == "" || dir == "." {
		// Cayó en el workspace: cualquier archivo pudo ser reemplazado.
		return execRe.MatchString(script)
	}
	d := regexp.QuoteMeta(dir)
	re := regexp.MustCompile(`(?m)((^|[;&|]\s*)((bash|sh|source|python3?|node|chmod \+x)\s+)?|\bcd\s+)["']?(\./)?` + d + `(/|["']?\s*($|[;&|]))`)
	return re.MatchString(script)
}

// follow entra en una action compuesta o en un workflow reutilizable y mira
// qué hace con los datos que recibe. line es la línea de la llamada.
func (s *scanner) follow(ref string, with *yaml.Node, line, depth int, seen map[string]bool) {
	if s.resolve == nil || depth > maxDepth || seen[ref] {
		return
	}
	data, err := s.resolve(ref)
	if err != nil {
		s.warnings = append(s.warnings, fmt.Sprintf("%s: %v", ref, err))
		return
	}
	if data == nil {
		return
	}
	root, err := parse(ref, data)
	if err != nil {
		s.warnings = append(s.warnings, err.Error())
		return
	}
	seen[ref] = true
	defer delete(seen, ref)

	// Qué entradas llegan con datos de fuera.
	inputs := get(root, "inputs")
	if on := get(root, "on"); inputs == nil {
		inputs = get(get(on, "workflow_call"), "inputs")
	}
	dirty := map[string]bool{}
	if inputs != nil && inputs.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(inputs.Content); i += 2 {
			if d := get(inputs.Content[i+1], "default"); d != nil && untrustedRe.MatchString(d.Value) {
				dirty[inputs.Content[i].Value] = true
			}
		}
	}
	if with != nil && with.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(with.Content); i += 2 {
			v := resolve(with.Content[i+1]).Value
			dirty[with.Content[i].Value] = untrustedRe.MatchString(v) || s.usesTainted(v) || usesInput(v, s.inputs)
		}
	}

	outer := s.inputs
	s.inputs = dirty
	defer func() { s.inputs = outer }()

	steps := []*yaml.Node{}
	if runs := get(root, "runs"); runs != nil {
		if u := get(runs, "using"); u == nil || u.Value != "composite" {
			return // las actions de JavaScript y Docker no se analizan
		}
		if st := get(runs, "steps"); st != nil {
			steps = st.Content
		}
	}
	for _, job := range values(get(root, "jobs")) {
		if u := get(job, "uses"); u != nil {
			s.follow(u.Value, get(job, "with"), line, depth+1, seen)
		}
		if st := get(job, "steps"); st != nil {
			steps = append(steps, st.Content...)
		}
	}
	for _, st := range steps {
		code := []*yaml.Node{get(st, "run")}
		if u := get(st, "uses"); u != nil {
			if unpinned(u.Value) {
				s.note = "dentro de " + ref
				s.add("GHA004", Medium, line, "uses: "+u.Value)
				s.note = ""
			}
			if strings.HasPrefix(u.Value, "actions/github-script@") {
				code = append(code, get(get(st, "with"), "script"))
			}
			s.follow(u.Value, get(st, "with"), line, depth+1, seen)
		}
		for _, c := range code {
			if c == nil {
				continue
			}
			for _, m := range exprRe.FindAllStringSubmatch(c.Value, -1) {
				if untrustedRe.MatchString(m[1]) || usesInput(m[1], dirty) {
					s.note = "dentro de " + ref
					s.add("GHA002", s.severity(), line, m[0])
					s.note = ""
				}
			}
		}
	}
}

func usesInput(expr string, dirty map[string]bool) bool {
	for _, m := range inputRe.FindAllStringSubmatch(expr, -1) {
		if dirty[m[1]] {
			return true
		}
	}
	return false
}
