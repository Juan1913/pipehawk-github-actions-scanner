package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestExitCodes(t *testing.T) {
	cases := []struct {
		args []string
		want int
	}{
		{[]string{"scan", "../../examples/vulnerable"}, 1},
		{[]string{"scan", "../../examples/seguro"}, 0},
		{[]string{"scan", "../../examples/vulnerable", "--fail-on", "none"}, 0},
		{[]string{"scan", "--format", "xml"}, 2},
		{[]string{"scan", "no-existe"}, 2},
		{[]string{"repo", "../../etc"}, 2},
		{[]string{"explain", "GHA999"}, 2},
	}
	for _, c := range cases {
		if got, _ := run(c.args, &bytes.Buffer{}); got != c.want {
			t.Errorf("%v: código %d, esperaba %d", c.args, got, c.want)
		}
	}
}

func TestSARIFUsaRutasDelRepositorio(t *testing.T) {
	var out bytes.Buffer
	if _, err := run([]string{"scan", "../../examples/vulnerable", "--format", "sarif"}, &out); err != nil {
		t.Fatal(err)
	}
	if !json.Valid(out.Bytes()) || !strings.Contains(out.String(), `"uri":".github/workflows/pr.yml"`) {
		t.Fatal(out.String())
	}
}

func TestRepoRemoto(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/workflows") {
			w.Write([]byte(`[{"name":"a.yml","path":".github/workflows/a.yml","type":"file"},{"name":"x.md","type":"file"}]`))
			return
		}
		w.Write([]byte("on: push\njobs: {}\n"))
	}))
	defer srv.Close()
	old := apiURL
	apiURL = srv.URL
	defer func() { apiURL = old }()

	files, err := fetch("alguien/proyecto")
	if err != nil || len(files) != 1 {
		t.Fatal(files, err)
	}
}

func fake(t *testing.T, h http.HandlerFunc) {
	t.Helper()
	srv := httptest.NewServer(h)
	old := apiURL
	apiURL = srv.URL
	t.Cleanup(func() { apiURL = old; srv.Close() })
}

func TestActionRemota(t *testing.T) {
	var asked string
	fake(t, func(w http.ResponseWriter, r *http.Request) {
		asked = r.URL.RequestURI()
		w.Write([]byte("runs: {}"))
	})
	if _, err := action("", "dueno/repo/sub@v1"); err != nil || asked != "/repos/dueno/repo/contents/sub/action.yml?ref=v1" {
		t.Fatal(asked, err)
	}
	// Las oficiales no se descargan y no se puede salir del repositorio.
	if data, err := action("", "actions/checkout@v4"); data != nil || err != nil {
		t.Fatal("no debía seguirla")
	}
	if _, err := action("a/b", "./../../x"); err == nil {
		t.Fatal("aceptó una ruta con ..")
	}
}

func TestConfiguracionRemota(t *testing.T) {
	fake(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/permissions"):
			w.Write([]byte(`{"allowed_actions":"all","sha_pinning_required":false}`))
		case strings.HasSuffix(r.URL.Path, "/workflow"):
			w.Write([]byte(`{"default_workflow_permissions":"write"}`))
		default:
			http.NotFound(w, r)
		}
	})
	c, err := settings("a/b")
	if err != nil || len(c.Check("a/b")) != 2 {
		t.Fatal(c, err)
	}
}

func TestLecturaLocalNoSaleDelProyecto(t *testing.T) {
	if _, err := readLocal("../../examples", "./../main.go.yml"); err == nil {
		t.Fatal("salió de la raíz")
	}
}
