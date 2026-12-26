// pipehawk audita workflows de GitHub Actions desde la óptica de un atacante.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/Juan1913/pipehawk-github-actions-scanner/internal/report"
	"github.com/Juan1913/pipehawk-github-actions-scanner/internal/scan"
)

// version se puede fijar al compilar con -ldflags "-X main.version=...".
var version = "0.2.0"

const usage = `pipehawk: auditor de GitHub Actions

  pipehawk scan [ruta]           revisa un proyecto local (por defecto, el actual)
  pipehawk repo dueño/nombre     revisa un repositorio de GitHub sin clonarlo
  pipehawk rules                 lista las reglas
  pipehawk explain GHA002        explica el ataque y la corrección

Opciones de scan y repo:
  --format text|json|sarif|report     (por defecto text)
  --fail-on low|medium|high|critical|none   (por defecto high)
  --deep                              sigue también las actions de terceros
  --settings                          revisa la configuración (solo repo, requiere admin)

Código de salida: 0 sin hallazgos graves, 1 con hallazgos, 2 si hubo un error.
`

func main() {
	code, err := run(os.Args[1:], os.Stdout)
	if err != nil {
		fmt.Fprintln(os.Stderr, "pipehawk:", err)
	}
	os.Exit(code)
}

func run(args []string, out io.Writer) (int, error) {
	if len(args) == 0 {
		fmt.Fprint(out, usage)
		return 2, nil
	}
	cmd, args := args[0], args[1:]
	switch cmd {
	case "rules":
		for _, r := range scan.Rules {
			fmt.Fprintf(out, "%s  %s\n", r.ID, r.Title)
		}
		return 0, nil
	case "explain":
		if len(args) == 1 {
			if r, ok := scan.Lookup(strings.ToUpper(args[0])); ok {
				fmt.Fprintf(out, "%s  %s\n\nCómo se abusa:\n  %s\n\nCómo se corrige:\n  %s\n", r.ID, r.Title, r.Attack, r.Fix)
				return 0, nil
			}
		}
		return 2, errors.New("regla desconocida, mira: pipehawk rules")
	case "version":
		fmt.Fprintln(out, version)
		return 0, nil
	case "scan", "repo":
	default:
		fmt.Fprint(out, usage)
		return 2, nil
	}

	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	format := fs.String("format", "text", "text, json, sarif o report")
	failOn := fs.String("fail-on", "high", "severidad mínima que devuelve 1")
	deep := fs.Bool("deep", false, "sigue las actions de terceros")
	cfg := fs.Bool("settings", false, "revisa la configuración del repositorio")
	var targets []string
	// Permite poner las opciones antes o después de la ruta.
	for {
		if err := fs.Parse(args); err != nil {
			return 2, nil
		}
		if fs.NArg() == 0 {
			break
		}
		targets = append(targets, fs.Arg(0))
		args = fs.Args()[1:]
	}
	threshold, ok := scan.ParseSeverity(*failOn)
	if !ok && *failOn != "none" {
		return 2, fmt.Errorf("--fail-on no válido: %s", *failOn)
	}
	if *format != "text" && *format != "json" && *format != "sarif" && *format != "report" {
		return 2, fmt.Errorf("--format no válido: %s", *format)
	}
	if len(targets) > 1 || (cmd == "repo" && len(targets) != 1) {
		return 2, errors.New("indica un solo objetivo")
	}

	if *cfg && cmd != "repo" {
		return 2, errors.New("--settings solo funciona con: pipehawk repo dueño/nombre")
	}

	var files map[string][]byte
	var err error
	if cmd == "repo" {
		files, err = fetch(targets[0])
	} else {
		files, err = local(append(targets, ".")[0])
	}
	if err != nil {
		return 2, err
	}
	if len(files) == 0 {
		return 2, errors.New("no encontré workflows que revisar")
	}

	var root string
	if cmd == "scan" {
		root = projectRoot(append(targets, ".")[0])
	}
	res := scan.Project(files, func(ref string) ([]byte, error) {
		isLocal := strings.HasPrefix(ref, "./")
		switch {
		case cmd == "scan" && isLocal:
			return readLocal(root, ref)
		case isLocal:
			return action(targets[0], ref)
		case *deep:
			return action("", ref)
		}
		return nil, nil
	})
	found, failures := res.Findings, res.Errors
	for _, w := range res.Warnings {
		fmt.Fprintln(os.Stderr, "pipehawk: no pude seguir", w)
	}
	if *cfg {
		c, err := settings(targets[0])
		if err != nil {
			failures = append(failures, err)
		}
		found = append(found, c.Check(targets[0])...)
	}

	switch *format {
	case "json":
		err = report.JSON(out, found)
	case "report":
		err = report.Markdown(out, found, res.Scanned)
	case "sarif":
		err = report.SARIF(out, found, version)
	default:
		report.Text(out, found, res.Scanned, isTerminal(out))
	}
	// Un archivo que no se pudo leer no debe pasar como limpio.
	if err = errors.Join(append(failures, err)...); err != nil {
		return 2, err
	}
	for _, f := range found {
		if *failOn != "none" && f.Severity >= threshold {
			return 1, nil
		}
	}
	return 0, nil
}

func isYAML(name string) bool {
	return strings.HasSuffix(name, ".yml") || strings.HasSuffix(name, ".yaml")
}

// local acepta un proyecto, una carpeta de workflows o un archivo suelto.
func local(path string) (map[string][]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	paths := []string{path}
	if info.IsDir() {
		dir := filepath.Join(path, ".github", "workflows")
		if _, err := os.Stat(dir); err != nil {
			dir = path
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			return nil, err
		}
		paths = nil
		for _, e := range entries {
			if e.Type().IsRegular() && isYAML(e.Name()) {
				paths = append(paths, filepath.Join(dir, e.Name()))
			}
		}
	}
	files := map[string][]byte{}
	for _, p := range paths {
		data, err := os.ReadFile(p)
		if err != nil {
			return nil, err
		}
		files[displayName(p)] = data
	}
	return files, nil
}

// projectRoot localiza la carpeta que contiene .github.
func projectRoot(target string) string {
	abs, err := filepath.Abs(target)
	if err != nil {
		return target
	}
	if i := strings.LastIndex(filepath.ToSlash(abs)+"/", "/.github/"); i >= 0 {
		return abs[:i]
	}
	return abs
}

// readLocal lee una action o workflow del propio proyecto, sin salirse de él.
func readLocal(root, ref string) ([]byte, error) {
	dir, err := os.OpenRoot(root)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	var data []byte
	for _, file := range candidates(strings.TrimPrefix(ref, "./")) {
		if data, err = dir.ReadFile(file); err == nil {
			return data, nil
		}
	}
	return nil, err
}

// displayName deja la ruta relativa a la raíz del proyecto, que es lo que
// GitHub necesita para situar cada hallazgo del informe SARIF.
func displayName(p string) string {
	slashed := filepath.ToSlash(p)
	if abs, err := filepath.Abs(p); err == nil {
		full := filepath.ToSlash(abs)
		if i := strings.LastIndex(full, "/.github/workflows/"); i >= 0 {
			return full[i+1:]
		}
	}
	return slashed
}

func isTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok || os.Getenv("NO_COLOR") != "" {
		return false
	}
	info, err := f.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}
