package config

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// Every setting that is read stands in Names: the check of the settings and the history of the configuration go by them.
func TestEverySettingIsNamed(t *testing.T) {
	files, err := parser.ParseDir(token.NewFileSet(), ".", func(f fs.FileInfo) bool { return !strings.HasSuffix(f.Name(), "_test.go") }, 0)
	if err != nil {
		t.Fatal(err)
	}
	setting, read := regexp.MustCompile(`^"[A-Z][A-Z0-9]*(_[A-Z0-9]+)*"$`), map[string]bool{}
	ast.Inspect(files["config"], func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		// The loader is l in all of its methods, and what it hands to others.
		if f, ok := call.Fun.(*ast.SelectorExpr); ok {
			if of, ok := f.X.(*ast.Ident); ok && of.Name == "l" && f.Sel.Name != "fail" {
				for i, a := range call.Args {
					x, ok := a.(*ast.BasicLit)
					if !ok || !setting.MatchString(x.Value) || i > 0 && f.Sel.Name != "env" { // the others are defaults and words
						continue
					}
					read[strings.Trim(x.Value, `"`)] = true
				}
			}
		}
		return true
	})
	if len(read) < 60 {
		t.Fatalf("only %d settings were found, so this test does not see them", len(read))
	}
	for name := range read {
		if !slices.Contains(Names, name) {
			t.Errorf("%s is read and not in Names", name)
		}
	}
}
