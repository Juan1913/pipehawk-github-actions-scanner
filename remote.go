package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"
)

var apiURL = "https://api.github.com"

var repoRe = regexp.MustCompile(`^[A-Za-z0-9-]+/[A-Za-z0-9._-]+$`)

const maxSize = 1 << 20

// fetch descarga los workflows de un repositorio usando la API de GitHub.
// Solo lee archivos: no clona ni ejecuta nada.
func fetch(repo string) (map[string][]byte, error) {
	if !repoRe.MatchString(repo) || strings.HasSuffix(repo, "/.") || strings.HasSuffix(repo, "/..") {
		return nil, fmt.Errorf("repositorio no válido: %q (usa dueño/nombre)", repo)
	}
	base := apiURL + "/repos/" + repo + "/contents/.github/workflows"
	body, err := apiGet(base, "application/vnd.github+json")
	if err != nil {
		return nil, err
	}
	var entries []struct{ Name, Path, Type string }
	if err := json.Unmarshal(body, &entries); err != nil {
		return nil, err
	}
	files := map[string][]byte{}
	for _, e := range entries {
		if e.Type != "file" || !isYAML(e.Name) {
			continue
		}
		data, err := apiGet(base+"/"+url.PathEscape(e.Name), "application/vnd.github.raw")
		if err != nil {
			return nil, err
		}
		files[e.Path] = data
	}
	return files, nil
}

func apiGet(u, accept string) ([]byte, error) {
	req, err := http.NewRequest(http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", accept)
	req.Header.Set("User-Agent", "ghawk")
	token := os.Getenv("GITHUB_TOKEN")
	if token == "" {
		token = os.Getenv("GH_TOKEN")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	res, err := (&http.Client{Timeout: 20 * time.Second}).Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GitHub respondió %s (¿existe el repo y tiene .github/workflows?)", res.Status)
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, maxSize+1))
	if len(data) > maxSize {
		return nil, fmt.Errorf("respuesta demasiado grande")
	}
	return data, err
}
