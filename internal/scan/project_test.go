package scan

import "testing"

func project(files, refs map[string]string) []Finding {
	in := map[string][]byte{}
	for k, v := range files {
		in[k] = []byte(v)
	}
	return Project(in, func(ref string) ([]byte, error) {
		if v, ok := refs[ref]; ok {
			return []byte(v), nil
		}
		return nil, nil
	}).Findings
}

func one(t *testing.T, found []Finding, rule string, sev Severity) {
	t.Helper()
	if len(found) != 1 || found[0].Rule != rule || found[0].Severity != sev {
		t.Fatalf("esperaba %s %s, salió %+v", rule, sev, found)
	}
}

func TestArtefactoDeUnPR(t *testing.T) {
	pr := "name: build\non: pull_request\n" + perm + step + "      - uses: actions/upload-artifact@v4\n"
	run := "on:\n  workflow_run:\n    workflows: [build]\n" + perm + step +
		"      - uses: actions/download-artifact@v4\n        with:\n          run-id: ${{ github.event.workflow_run.id }}\n"
	one(t, project(map[string]string{"pr.yml": pr, "run.yml": run + "      - run: cat vars.txt >> $GITHUB_ENV\n"}, nil), "GHA011", Critical)
	one(t, project(map[string]string{"pr.yml": pr, "run.yml": run}, nil), "GHA011", Medium)
	one(t, project(map[string]string{"run.yml": run + "      - run: bash ./deploy.sh\n"}, nil), "GHA011", Critical)
}

func TestEntraEnActionsCompuestas(t *testing.T) {
	wf := "on: issues\n" + perm + step + "      - uses: ./act\n        with:\n          title: ${{ github.event.issue.title }}\n"
	bad := "inputs:\n  title: {}\nruns:\n  using: composite\n  steps:\n    - run: echo ${{ inputs.title }}\n      shell: bash\n"
	safe := "inputs:\n  title: {}\nruns:\n  using: composite\n  steps:\n    - env:\n        T: ${{ inputs.title }}\n      run: echo \"$T\"\n      shell: bash\n"
	one(t, project(map[string]string{"w.yml": wf}, map[string]string{"./act": bad}), "GHA002", Critical)
	if f := project(map[string]string{"w.yml": wf}, map[string]string{"./act": safe}); len(f) != 0 {
		t.Fatal(f)
	}
	// Una action que se llama a sí misma no puede colgar el análisis.
	loop := "runs:\n  using: composite\n  steps:\n    - uses: ./act\n"
	project(map[string]string{"w.yml": wf}, map[string]string{"./act": loop})
}

func TestCondiciones(t *testing.T) {
	cases := map[string]bool{
		"github.event.pull_request.head.repo.full_name == github.repository":                 true,
		"${{ github.event.comment.author_association == 'OWNER' }}":                          true,
		`contains(fromJSON('["OWNER", "MEMBER"]'), github.event.comment.author_association)`: true,
		"github.actor == 'juan' && success()":                                                true,
		"github.actor == 'juan' || true":                                                     false,
		"github.actor == 'dependabot[bot]'":                                                  false,
		"contains(github.event.pull_request.labels.*.name, 'safe')":                          false,
		"github.event.comment.author_association != 'NONE'":                                  false,
	}
	for cond, want := range cases {
		if guarded(cond) != want {
			t.Errorf("guarded(%q) = %v", cond, !want)
		}
	}
	wf := "on: issue_comment\n" + perm + "jobs:\n  a:\n    if: github.event.comment.author_association == 'OWNER'\n    steps:\n      - run: echo ${{ github.event.comment.body }}\n"
	one(t, project(map[string]string{"w.yml": wf}, nil), "GHA002", Medium)
}

func TestConfiguracion(t *testing.T) {
	weak := Settings{DefaultPermissions: "write", CanApprovePR: true, AllowedActions: "all", ForkApproval: "first_time_contributors_new_to_github"}
	if n := len(weak.Check("a/b")); n != 4 {
		t.Fatal(n)
	}
	if f := (Settings{DefaultPermissions: "read", SHAPinning: true}).Check("a/b"); len(f) != 0 {
		t.Fatal(f)
	}
}

func TestCadaActionSePideUnaVez(t *testing.T) {
	calls := 0
	wf := "on: push\n" + perm + step + "      - uses: ./a\n      - uses: ./a\n"
	Project(map[string][]byte{"w.yml": []byte(wf), "x.yml": []byte(wf)}, func(string) ([]byte, error) {
		calls++
		return []byte("runs: {using: composite}"), nil
	})
	if calls != 1 {
		t.Fatal(calls)
	}
}

func TestLeerElArtefactoNoEsEjecutarlo(t *testing.T) {
	cases := map[string]bool{
		`node scripts/upload.js "${{ runner.temp }}/art"`: false,
		"node scripts/upload.js art":                      false,
		"bash art/deploy.sh":                              true,
		"./art/run":                                       true,
		"cd art && make":                                  true,
		"echo ok; sh ./art/x.sh":                          true,
	}
	for script, want := range cases {
		if runsDownloaded(script, "art") != want {
			t.Errorf("%q: esperaba %v", script, want)
		}
	}
}
