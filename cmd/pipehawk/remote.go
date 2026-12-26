package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/Juan1913/pipehawk-github-actions-scanner/internal/scan"
)

var apiURL = "https://api.github.com"

var repoRe = regexp.MustCompile(`^[A-Za-z0-9-]+/[A-Za-z0-9._-]+$`)

const maxSize = 1 << 20

// action descarga el archivo al que apunta un uses: remoto o local de repo.
func action(repo, ref string) ([]byte, error) {
	target, at := ref, ""
	if local, ok := strings.CutPrefix(ref, "./"); ok {
		target = local
	} else {
		var found bool
		target, at, found = strings.Cut(ref, "@")
		parts := strings.SplitN(target, "/", 3)
		if !found || len(parts) < 2 || parts[0] == "actions" || parts[0] == "github" || strings.HasPrefix(ref, "docker:") {
			return nil, nil
		}
		repo, target = parts[0]+"/"+parts[1], ""
		if len(parts) == 3 {
			target = parts[2]
		}
	}
	if !repoRe.MatchString(repo) || slices.Contains(strings.Split(target, "/"), "..") {
		return nil, fmt.Errorf("referencia no válida")
	}
	var last error
	for _, file := range candidates(target) {
		u := url.URL{Path: "/repos/" + repo + "/contents/" + file}
		full := apiURL + u.EscapedPath()
		if at != "" {
			full += "?ref=" + url.QueryEscape(at)
		}
		data, err := apiGet(full, "application/vnd.github.raw")
		if err == nil {
			return data, nil
		}
		last = err
	}
	return nil, last
}

// candidates da los nombres que puede tener lo referenciado.
func candidates(target string) []string {
	if isYAML(target) {
		return []string{target}
	}
	return []string{path.Join(target, "action.yml"), path.Join(target, "action.yaml")}
}

// settings lee la configuración de Actions. Necesita un token con permisos de
// administración sobre el repositorio.
func settings(repo string) (scan.Settings, error) {
	var c scan.Settings
	if !repoRe.MatchString(repo) {
		return c, fmt.Errorf("repositorio no válido: %q", repo)
	}
	base := apiURL + "/repos/" + repo + "/actions/permissions"
	for i, suffix := range []string{"", "/workflow", "/fork-pr-contributor-approval"} {
		data, err := apiGet(base+suffix, "application/vnd.github+json")
		if err != nil {
			if i == 2 { // no existe en repos privados
				continue
			}
			return c, fmt.Errorf("no pude leer la configuración (hace falta ser administrador): %w", err)
		}
		if err := json.Unmarshal(data, &c); err != nil {
			return c, err
		}
	}
	return c, nil
}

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
	req.Header.Set("User-Agent", "pipehawk")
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
		return nil, fmt.Errorf("GitHub respondió %s", res.Status)
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, maxSize+1))
	if len(data) > maxSize {
		return nil, fmt.Errorf("respuesta demasiado grande")
	}
	return data, err
}
