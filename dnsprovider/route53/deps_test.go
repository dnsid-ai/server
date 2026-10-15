package route53_test

import (
	"os/exec"
	"strings"
	"testing"
)

const (
	module  = "github.com/dnsid-ai/server"
	thisPkg = module + "/dnsprovider/route53"
	awsPath = "github.com/aws/"
)

// TestOnlyThisPackageImportsAWS is step 11.3's done-when line: no package
// of this module other than this one imports the AWS SDK, in its code or
// its tests.
func TestOnlyThisPackageImportsAWS(t *testing.T) {
	cmd := exec.CommandContext(t.Context(), "go", "list",
		"-f", `{{.ImportPath}} {{join .Imports " "}} {{join .TestImports " "}} {{join .XTestImports " "}}`,
		"./...")
	cmd.Dir = "../.."
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list: %v", err)
	}
	seen := false
	for line := range strings.Lines(string(out)) {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		pkg, imports := fields[0], fields[1:]
		var aws []string
		for _, imp := range imports {
			if strings.HasPrefix(imp, awsPath) {
				aws = append(aws, imp)
			}
		}
		if pkg == thisPkg {
			seen = len(aws) > 0
			continue
		}
		if len(aws) > 0 {
			t.Errorf("%s imports the AWS SDK: %s; only %s may", pkg, strings.Join(aws, " "), thisPkg)
		}
	}
	if !seen {
		t.Fatalf("%s was not listed with an AWS import; the check is not seeing imports", thisPkg)
	}
}
