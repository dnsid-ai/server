package routes

import (
	"go/ast"
	"go/parser"
	"go/token"
	"strings"
	"testing"
)

// TestEverySchemaIsAnAlias fails when the generated file defines a schema
// type of its own instead of aliasing the api package's or dnsid-go's, which
// happens when a schema is added to api/openapi.yaml with neither x-go-type
// nor an entry in overlay.yaml. Two definitions of one wire shape in the
// module is the leak the overlay exists to prevent.
func TestEverySchemaIsAnAlias(t *testing.T) {
	f, err := parser.ParseFile(token.NewFileSet(), "openapi.gen.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, decl := range f.Decls {
		gd, ok := decl.(*ast.GenDecl)
		if !ok || gd.Tok != token.TYPE {
			continue
		}
		for _, spec := range gd.Specs {
			ts := spec.(*ast.TypeSpec)
			if ts.Assign.IsValid() || isPlumbing(ts.Name.Name) {
				continue
			}
			t.Errorf("%s is generated as its own type; bind it in overlay.yaml or with x-go-type", ts.Name.Name)
		}
	}
}

// isPlumbing reports whether name is a type the server side owns rather
// than a schema: the per-operation parameter and body types, the handler
// interface and its wrapper, and the parameter binding errors. The list is
// exact where it can be, so a schema that happens to end in Error or Body
// is still caught.
func isPlumbing(name string) bool {
	switch name {
	case "ServerInterface", "ServerInterfaceWrapper", "MiddlewareFunc", "ServeMux", "StdHTTPServerOptions",
		"UnescapedCookieParamError", "UnmarshalingParamError", "RequiredParamError",
		"RequiredHeaderError", "InvalidParamFormatError", "TooManyValuesForParamError":
		return true
	}
	return strings.HasSuffix(name, "Params") || strings.HasSuffix(name, "JSONBody") || strings.HasSuffix(name, "JSONRequestBody")
}
