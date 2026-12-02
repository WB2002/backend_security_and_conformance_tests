package continuous

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/pc/backend-boilerplate-conformance-tests/internal/graph"
	"github.com/pc/backend-boilerplate-conformance-tests/internal/runner"
	"github.com/pc/backend-boilerplate-conformance-tests/internal/types"
)

const maxSBOMFileBytes int64 = 2 * 1024 * 1024 // 2 MiB

type embeddedCDXDoc struct {
	Components []struct {
		BomRef  string `json:"bom-ref"`
		Name    string `json:"name"`
		Version string `json:"version"`
		Purl    string `json:"purl"`
	} `json:"components"`
	Vulnerabilities []struct {
		ID          string `json:"id"`
		Description string `json:"description"`
		Ratings     []struct {
			Severity string `json:"severity"`
		} `json:"ratings"`
		Affects []struct {
			Ref string `json:"ref"`
		} `json:"affects"`
	} `json:"vulnerabilities"`
}

func readRegularFileCapped(path string, maxBytes int64) ([]byte, string, error) {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return nil, "", errors.New("sbomPath must not be empty")
	}
	absPath, err := filepath.Abs(trimmed)
	if err != nil {
		return nil, "", fmt.Errorf("resolve sbomPath: %w", err)
	}
	resolved, err := filepath.EvalSymlinks(absPath)
	if err != nil {
		return nil, "", fmt.Errorf("eval symlinks for sbomPath: %w", err)
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return nil, "", fmt.Errorf("stat sbomPath: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, "", fmt.Errorf("sbomPath %q is not a regular file", path)
	}
	f, err := os.Open(resolved)
	if err != nil {
		return nil, "", fmt.Errorf("open sbomPath: %w", err)
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, "", fmt.Errorf("read sbomPath: %w", err)
	}
	if int64(len(data)) > maxBytes {
		return nil, "", fmt.Errorf("sbomPath %q exceeds %d byte limit", path, maxBytes)
	}
	return data, resolved, nil
}

// synthesizeOSVFromEmbeddedCDX converts any CycloneDX top-level vulnerabilities
// array into OSV JSON so ParseCycloneDXSBOMGraph applies embedded CISA KEV
// elevation and node linking even when osv-scanner is unavailable offline.
func synthesizeOSVFromEmbeddedCDX(cdxBytes []byte) []byte {
	var doc embeddedCDXDoc
	if err := json.Unmarshal(cdxBytes, &doc); err != nil || len(doc.Vulnerabilities) == 0 {
		return nil
	}

	type compMeta struct {
		Name    string
		Version string
	}
	byRef := make(map[string]compMeta, len(doc.Components))
	for _, c := range doc.Components {
		meta := compMeta{Name: c.Name, Version: c.Version}
		if c.BomRef != "" {
			byRef[c.BomRef] = meta
		}
		if c.Purl != "" {
			byRef[c.Purl] = meta
		}
		if c.Name != "" {
			byRef[c.Name] = meta
			if c.Version != "" {
				byRef[c.Name+"@"+c.Version] = meta
			}
		}
	}

	type osvVuln struct {
		ID               string `json:"id"`
		Summary          string `json:"summary"`
		DatabaseSpecific struct {
			Severity string `json:"severity"`
		} `json:"database_specific"`
	}
	type osvPkg struct {
		Package struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"package"`
		Vulnerabilities []osvVuln `json:"vulnerabilities"`
	}
	var packages []osvPkg

	for _, v := range doc.Vulnerabilities {
		id := strings.TrimSpace(v.ID)
		if id == "" {
			continue
		}
		sev := "HIGH"
		if len(v.Ratings) > 0 && strings.TrimSpace(v.Ratings[0].Severity) != "" {
			sev = strings.ToUpper(strings.TrimSpace(v.Ratings[0].Severity))
		}
		vulnEntry := osvVuln{
			ID:      id,
			Summary: strings.TrimSpace(v.Description),
		}
		vulnEntry.DatabaseSpecific.Severity = sev

		if len(v.Affects) == 0 {
			var p osvPkg
			p.Package.Name = "sbom-root"
			p.Vulnerabilities = []osvVuln{vulnEntry}
			packages = append(packages, p)
			continue
		}
		for _, aff := range v.Affects {
			meta, ok := byRef[aff.Ref]
			if !ok {
				meta = compMeta{Name: aff.Ref}
			}
			var p osvPkg
			p.Package.Name = meta.Name
			p.Package.Version = meta.Version
			p.Vulnerabilities = []osvVuln{vulnEntry}
			packages = append(packages, p)
		}
	}

	if len(packages) == 0 {
		return nil
	}
	out, err := json.Marshal(map[string]any{
		"results": []map[string]any{
			{"packages": packages},
		},
	})
	if err != nil {
		return nil
	}
	return out
}

// RescanCycloneDXSBOM evaluates an existing CycloneDX sbom.cdx.json against
// osv-scanner --sbom (when available), embedded CISA KEV, license extraction,
// and optional FIRST EPSS API enrichment without requiring source code or a running app.
func RescanCycloneDXSBOM(
	ctx context.Context,
	sbomPath string,
	onlineEnrich bool,
	mode runner.ExecutionMode,
	execFn runner.CommandExecutor,
) (types.DependencyGraph, []types.SecurityFinding, []byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return types.DependencyGraph{}, nil, nil, err
	}

	cdxBytes, resolvedPath, err := readRegularFileCapped(sbomPath, maxSBOMFileBytes)
	if err != nil {
		return types.DependencyGraph{}, nil, nil, err
	}

	var osvBytes []byte
	if execFn != nil || runner.IsToolAvailable(mode, runner.ToolOSVScanner) {
		sbomArg := resolvedPath
		var workDir string
		if runner.ResolveEffectiveMode(mode, runner.ToolOSVScanner) == runner.ModeDocker {
			workDir = filepath.Dir(resolvedPath)
			sbomArg = "/out/" + filepath.Base(resolvedPath)
		}

		res, osvErr := runner.RunTool(ctx, runner.ToolInvocationOptions{
			Tool:             runner.ToolOSVScanner,
			Args:             []string{"scan", "--format", "json", "--sbom", sbomArg},
			WorkDir:          workDir,
			Mode:             mode,
			AllowedExitCodes: []int{0, 1},
		}, execFn)
		if osvErr != nil {
			if !errors.Is(osvErr, exec.ErrNotFound) {
				return types.DependencyGraph{}, nil, cdxBytes, fmt.Errorf("osv-scanner --sbom failed: %w", osvErr)
			}
		} else {
			osvBytes = []byte(res.Stdout)
		}
	}

	if len(strings.TrimSpace(string(osvBytes))) == 0 {
		osvBytes = synthesizeOSVFromEmbeddedCDX(cdxBytes)
	}

	g, findings, err := graph.ParseCycloneDXSBOMGraph(cdxBytes, osvBytes)
	if err != nil {
		return g, findings, cdxBytes, err
	}

	findings = graph.DeduplicateFindings(findings)
	findings = graph.EnrichFindingsWithEPSS(ctx, findings, onlineEnrich)
	return g, findings, cdxBytes, nil
}
