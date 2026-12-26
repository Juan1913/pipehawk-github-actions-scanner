package scan

import (
	"slices"
	"testing"
)

const step = "\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n"
const perm = "permissions:\n  contents: read\n"

func TestRules(t *testing.T) {
	cases := []struct {
		name, yaml string
		want       []string
	}{
		{"checkout del PR con privilegios", "on: pull_request_target\n" + perm + step +
			"      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n", []string{"GHA001"}},
		{"el mismo checkout en pull_request es normal", "on: pull_request\n" + perm + step +
			"      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n", nil},
		{"título del issue en un script", "on: issues\n" + perm + step +
			"      - run: echo \"${{ github.event.issue.title }}\"\n", []string{"GHA002"}},
		{"pasado por env no es inyección", "on: issues\n" + perm + step +
			"      - env:\n          T: ${{ github.event.issue.title }}\n        run: echo \"$T\"\n", nil},
		{"github-script", "on: issue_comment\n" + perm + step +
			"      - uses: actions/github-script@v7\n        with:\n          script: console.log('${{ github.event.comment.body }}')\n", []string{"GHA002"}},
		{"env contaminado usado con expresión", "on: issues\n" + perm + step +
			"      - env:\n          T: ${{ github.event.issue.title }}\n        run: echo ${{ env.T }}\n", []string{"GHA002"}},
		{"env contaminado no pasa a otro paso", "on: issues\n" + perm + step +
			"      - env:\n          T: ${{ github.event.issue.title }}\n        run: echo \"$T\"\n      - env:\n          T: fijo\n        run: echo ${{ env.T }}\n", nil},
		{"sin permissions", "on: push" + step + "      - run: make\n", []string{"GHA003"}},
		{"action sin fijar", "on: push\n" + perm + step + "      - uses: someone/thing@v1\n", []string{"GHA004"}},
		{"action fijada", "on: push\n" + perm + step + "      - uses: someone/thing@0123456789012345678901234567890123456789\n", nil},
		{"secrets inherit", "on: push\n" + perm + "jobs:\n  a:\n    uses: ./.github/workflows/x.yml\n    secrets: inherit\n", []string{"GHA005"}},
		{"runner propio", "on: [pull_request]\n" + perm + "jobs:\n  a:\n    runs-on: [self-hosted, linux]\n    steps: []\n", []string{"GHA006"}},
		{"volcado de secretos", "on: push\n" + perm + step + "      - env:\n          ALL: ${{ toJSON(secrets) }}\n        run: make\n", []string{"GHA007"}},
		{"comandos inseguros", "on: push\n" + perm + "env:\n  ACTIONS_ALLOW_UNSECURE_COMMANDS: true" + step + "      - run: make\n", []string{"GHA008"}},
		{"curl a bash", "on: push\n" + perm + step + "      - run: curl -s https://example.com/i.sh | bash\n", []string{"GHA009"}},
		{"credencial escrita", "on: push\n" + perm + "env:\n  K: AKIAIOSFODNN7EXAMPLE" + step + "      - run: make\n", []string{"GHA010"}},
		{"ignorado a propósito", "on: push\n" + perm + step + "      - uses: someone/thing@v1 # pipehawk:ignore GHA004\n", nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			found, err := File("w.yml", []byte(c.yaml))
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, f := range found {
				got = append(got, f.Rule)
			}
			if !slices.Equal(got, c.want) {
				t.Fatalf("esperaba %v, salió %v", c.want, got)
			}
		})
	}
}

func TestLineaDentroDeUnBloque(t *testing.T) {
	y := "on: issues\n" + perm + "jobs:\n  a:\n    steps:\n      - run: |\n          echo uno\n          echo ${{ github.event.issue.body }}\n"
	found, err := File("w.yml", []byte(y))
	if err != nil || len(found) != 1 {
		t.Fatal(found, err)
	}
	if found[0].Line != 9 || found[0].Severity != Critical {
		t.Fatalf("línea %d, severidad %s", found[0].Line, found[0].Severity)
	}
}

func TestYAMLRotoEsError(t *testing.T) {
	if _, err := File("w.yml", []byte("on: [push\n")); err == nil {
		t.Fatal("un archivo roto no puede salir limpio")
	}
}

func FuzzFile(f *testing.F) {
	f.Add([]byte("on: push\njobs:\n  a:\n    steps:\n      - run: echo ${{ github.head_ref }}\n"))
	f.Add([]byte("on: &a [push]\njobs: {a: {runs-on: *a, steps: [*a]}}\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = File("w.yml", data) // cualquier entrada debe terminar sin pánico
	})
}
