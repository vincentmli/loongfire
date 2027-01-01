package main

import (
	"embed"
	"fmt"
	"strings"
)

// Templates and default vectors are compiled into the binary so the agent is a
// single self-contained executable. They are also installed read-only under
// /usr/share/ai-ebpf-agent/templates by the LFS package for auditing.
//
//go:embed templates
var templatesFS embed.FS

func readTemplate(name string) (string, error) {
	b, err := templatesFS.ReadFile("templates/" + name)
	if err != nil {
		return "", fmt.Errorf("embedded template %s: %w", name, err)
	}
	return string(b), nil
}

func renderCore(g *GeneratedFunc) (string, error) {
	tmpl, err := readTemplate("ai_core.h.tmpl")
	if err != nil {
		return "", err
	}
	out := strings.Replace(tmpl, "/* __AI_PATTERNS__ */", strings.TrimRight(patternDeclarations(g.Patterns), "\n"), 1)
	out = strings.Replace(out, "/* __AI_FUNCTION__ */", strings.TrimSpace(g.Hoisted), 1)
	return out, nil
}

func renderBPF(loader, scenario string) (string, error) {
	switch scenario {
	case "dns", "sni":
	default:
		return "", fmt.Errorf("unsupported scenario %q", scenario)
	}
	if _, ok := loaderSpec(loader); !ok {
		return "", fmt.Errorf("unsupported loader %q", loader)
	}
	return readTemplate(loader + "_" + scenario + ".c.tmpl")
}

func renderHarness() (string, error) {
	return readTemplate("harness.c.tmpl")
}

func embeddedCompatHeader() (string, error) { return readTemplate("ai_compat.h") }
func embeddedParseHeader() (string, error)  { return readTemplate("ai_parse.h") }

func defaultBenignVectors(scenario string) (string, error) {
	return readTemplate("vectors/" + scenario + "_benign.txt")
}
