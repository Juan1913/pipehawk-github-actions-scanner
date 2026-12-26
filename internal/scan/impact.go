package scan

import (
	"maps"
	"regexp"
	"slices"

	"gopkg.in/yaml.v3"
)

// Impact resume qué tiene a su alcance el job afectado. Sirve para decidir
// qué arreglar primero.
type Impact struct {
	Job         string   `json:"job"`
	Events      []string `json:"events"`
	Secrets     []string `json:"secrets,omitempty"`
	Writes      []string `json:"write_permissions,omitempty"`
	DefaultPerm bool     `json:"default_permissions,omitempty"` // sin bloque permissions
	Cloud       bool     `json:"cloud_identity,omitempty"`      // id-token: write
	Environment string   `json:"environment,omitempty"`
}

var secretRe = regexp.MustCompile(`\bsecrets\.([A-Za-z_][A-Za-z0-9_]*)`)

// Las reglas en las que código ajeno llega a ejecutarse dentro del job.
var runsForeignCode = map[string]bool{"GHA001": true, "GHA002": true, "GHA006": true, "GHA011": true}

func (s *scanner) impact(name string, root, job *yaml.Node) *Impact {
	im := &Impact{Job: name, Events: s.triggers}
	found := map[string]bool{}
	seen := map[*yaml.Node]bool{}
	var visit func(*yaml.Node)
	visit = func(n *yaml.Node) {
		n = resolve(n)
		if n == nil || seen[n] {
			return
		}
		seen[n] = true
		for _, m := range secretRe.FindAllStringSubmatch(n.Value, -1) {
			if m[1] != "GITHUB_TOKEN" {
				found[m[1]] = true
			}
		}
		for _, c := range n.Content {
			visit(c)
		}
	}
	visit(job)
	visit(get(root, "env"))
	im.Secrets = slices.Sorted(maps.Keys(found))

	perm := get(job, "permissions")
	if perm == nil {
		perm = get(root, "permissions")
	}
	switch {
	case perm == nil:
		im.DefaultPerm = true
	case perm.Value == "write-all":
		im.Writes, im.Cloud = []string{"todos"}, true
	case perm.Kind == yaml.MappingNode:
		for i := 0; i+1 < len(perm.Content); i += 2 {
			key, value := perm.Content[i].Value, perm.Content[i+1].Value
			switch {
			case value != "write":
			case key == "id-token":
				im.Cloud = true
			default:
				im.Writes = append(im.Writes, key)
			}
		}
	}
	if env := get(job, "environment"); env != nil {
		if n := get(env, "name"); n != nil {
			env = n
		}
		im.Environment = env.Value
	}
	// En un pull_request desde un fork GitHub no entrega secretos ni escritura.
	if slices.Equal(s.triggers, []string{"pull_request"}) {
		im.Secrets, im.Writes, im.Cloud, im.DefaultPerm = nil, nil, false, false
	}
	return im
}

// Assets describe en palabras lo que queda expuesto.
func (im Impact) Assets() []string {
	var out []string
	for _, v := range im.Secrets {
		out = append(out, "secreto "+v)
	}
	for _, v := range im.Writes {
		out = append(out, "escritura en "+v)
	}
	if im.Cloud {
		out = append(out, "identidad OIDC (acceso a la nube)")
	}
	if im.DefaultPerm {
		out = append(out, "token con los permisos por defecto del repo")
	}
	if im.Environment != "" {
		out = append(out, "entorno "+im.Environment)
	}
	return out
}
