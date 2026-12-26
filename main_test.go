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
		{[]string{"scan", "examples/vulnerable"}, 1},
		{[]string{"scan", "examples/seguro"}, 0},
		{[]string{"scan", "examples/vulnerable", "--fail-on", "none"}, 0},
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
	if _, err := run([]string{"scan", "examples/vulnerable", "--format", "sarif"}, &out); err != nil {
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
