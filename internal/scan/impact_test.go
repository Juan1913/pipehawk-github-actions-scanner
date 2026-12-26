package scan

import (
	"slices"
	"testing"
)

func TestImpacto(t *testing.T) {
	wf := "on: issues\npermissions:\n  contents: write\n  id-token: write\njobs:\n  a:\n    environment: prod\n    steps:\n      - env:\n          K: ${{ secrets.DEPLOY_KEY }}\n        run: echo ${{ github.event.issue.title }}\n"
	found, err := File("w.yml", []byte(wf))
	if err != nil || len(found) != 1 || found[0].Impact == nil {
		t.Fatal(found, err)
	}
	im := found[0].Impact
	if !slices.Equal(im.Secrets, []string{"DEPLOY_KEY"}) || !slices.Equal(im.Writes, []string{"contents"}) || !im.Cloud || im.Environment != "prod" {
		t.Fatalf("%+v", im)
	}
}

func TestForkSinSecretos(t *testing.T) {
	wf := "on: pull_request\njobs:\n  a:\n    steps:\n      - env:\n          K: ${{ secrets.KEY }}\n        run: echo ${{ github.head_ref }}\n"
	found, _ := File("w.yml", []byte(wf))
	if len(found) != 2 || len(found[1].Impact.Assets()) != 0 {
		t.Fatalf("%+v", found)
	}
}
