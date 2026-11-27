package inventory_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/pc/backend-boilerplate-conformance-tests/internal/inventory"
	"github.com/pc/backend-boilerplate-conformance-tests/internal/types"
)

func TestLoadOpenAPISpec_ContainmentYAMLAndConfiguredFailure(t *testing.T) {
	parentDir := t.TempDir()
	targetDir := filepath.Join(parentDir, "repo")
	if err := os.MkdirAll(filepath.Join(targetDir, "specs"), 0o755); err != nil {
		t.Fatal(err)
	}

	outsideFile := filepath.Join(parentDir, "outside.json")
	if err := os.WriteFile(outsideFile, []byte(`{"openapi":"3.0.0","paths":{"/secret":{}}}`), 0o644); err != nil {
		t.Fatal(err)
	}

	yamlSpec := "paths:\n  /users/{id}:\n    get:\n    delete:\n"
	if err := os.WriteFile(filepath.Join(targetDir, "openapi.yaml"), []byte(yamlSpec), 0o644); err != nil {
		t.Fatal(err)
	}
	jsonSpec := `{"openapi":"3.0.0","paths":{"/orders":{"post":{}}}}`
	if err := os.WriteFile(filepath.Join(targetDir, "specs", "openapi.json"), []byte(jsonSpec), 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. Loads valid YAML via local discovery and valid JSON via ConfiguredURL inside TargetDir.
	doc, src, missing, err := inventory.LoadOpenAPISpec(context.Background(), inventory.LoadOpenAPIOptions{
		TargetDir: targetDir,
	})
	if err != nil || missing || src != "openapi.yaml" || string(doc) != yamlSpec {
		t.Fatalf("expected local YAML spec from openapi.yaml, got doc=%q src=%q missing=%v err=%v", string(doc), src, missing, err)
	}

	ops, err := inventory.ParseOpenAPIOperations(doc, types.BoilerplateManifest{})
	if err != nil {
		t.Fatalf("ParseOpenAPIOperations(YAML) failed: %v", err)
	}
	if len(ops) != 2 {
		t.Fatalf("expected 2 YAML operations, got %+v", ops)
	}
	var gotKeys []string
	for _, op := range ops {
		gotKeys = append(gotKeys, inventory.OperationKey(op.Method, op.PathTemplate))
	}
	if !slices.Contains(gotKeys, "GET /users/{}") || !slices.Contains(gotKeys, "DELETE /users/{}") {
		t.Fatalf("unexpected parsed YAML operation keys: %v", gotKeys)
	}

	doc, src, missing, err = inventory.LoadOpenAPISpec(context.Background(), inventory.LoadOpenAPIOptions{
		TargetDir:     targetDir,
		ConfiguredURL: "/specs/openapi.json",
	})
	if err != nil || missing || string(doc) != jsonSpec {
		t.Fatalf("expected configured JSON spec, got doc=%q src=%q missing=%v err=%v", string(doc), src, missing, err)
	}

	// 2. Rejects traversal and escaping symlinks.
	for _, badPath := range []string{"../outside.json", "/../outside.json", "specs/../../outside.json"} {
		doc, _, missing, err = inventory.LoadOpenAPISpec(context.Background(), inventory.LoadOpenAPIOptions{
			TargetDir:     targetDir,
			ConfiguredURL: badPath,
		})
		if len(doc) != 0 || err == nil || !missing {
			t.Fatalf("expected traversal %q rejected with configuredMissing=true and err!=nil, got len=%d missing=%v err=%v", badPath, len(doc), missing, err)
		}
	}

	escapeLink := filepath.Join(targetDir, "escape-link.json")
	if err := os.Symlink(outsideFile, escapeLink); err != nil {
		t.Skipf("symlink not supported in test environment: %v", err)
	}
	doc, _, missing, err = inventory.LoadOpenAPISpec(context.Background(), inventory.LoadOpenAPIOptions{
		TargetDir:     targetDir,
		ConfiguredURL: "escape-link.json",
	})
	if len(doc) != 0 || err == nil || !missing {
		t.Fatalf("expected escaping symlink rejected, got len=%d missing=%v err=%v", len(doc), missing, err)
	}

	// 3. Caps local reads at 2 MiB.
	const maxBytes = 2 * 1024 * 1024
	hugeData := make([]byte, maxBytes+4096)
	for i := range hugeData {
		hugeData[i] = 'a'
	}
	if err := os.WriteFile(filepath.Join(targetDir, "specs", "huge.json"), hugeData, 0o644); err != nil {
		t.Fatal(err)
	}
	doc, _, missing, err = inventory.LoadOpenAPISpec(context.Background(), inventory.LoadOpenAPIOptions{
		TargetDir:     targetDir,
		ConfiguredURL: "/specs/huge.json",
	})
	if err != nil || missing || len(doc) != maxBytes {
		t.Fatalf("expected 2 MiB capped read, got len=%d missing=%v err=%v", len(doc), missing, err)
	}

	// 4. Returns configuredMissing == true and non-nil err when ConfiguredURL receives HTTP 404 or 500.
	for _, code := range []int{http.StatusNotFound, http.StatusInternalServerError} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(code)
		}))
		doc, _, missing, err = inventory.LoadOpenAPISpec(context.Background(), inventory.LoadOpenAPIOptions{
			BaseURL:       srv.URL,
			ConfiguredURL: "/openapi.json",
		})
		srv.Close()
		if len(doc) != 0 || !missing || err == nil {
			t.Fatalf("status %d: expected doc=nil configuredMissing=true err!=nil, got len=%d missing=%v err=%v", code, len(doc), missing, err)
		}
	}

	// 5. Auto-discovers /swagger/doc.json when ConfiguredURL == "" and AutoDiscoverHTTP == true.
	emptyRepo := t.TempDir()
	swaggerBody := `{"swagger":"2.0","paths":{"/items":{"get":{}}}}`
	srvAuto := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/openapi.json":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<html>not openapi</html>`))
		case "/swagger/doc.json":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(swaggerBody))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srvAuto.Close()

	doc, src, missing, err = inventory.LoadOpenAPISpec(context.Background(), inventory.LoadOpenAPIOptions{
		TargetDir:        emptyRepo,
		BaseURL:          srvAuto.URL,
		ConfiguredURL:    "",
		AutoDiscoverHTTP: true,
	})
	if err != nil || missing || src != "/swagger/doc.json" || string(doc) != swaggerBody {
		t.Fatalf("expected auto-discovered /swagger/doc.json, got doc=%q src=%q missing=%v err=%v", string(doc), src, missing, err)
	}
}

func TestBuildInventory_MergesSourcesAndHandlesWildcardANY(t *testing.T) {
	m := types.BoilerplateManifest{
		Name:     "mixed-api",
		Language: types.LangTypeScript,
		Capabilities: types.ManifestCapabilities{
			Health: types.EndpointSpec{Method: "GET", Path: "/health"},
			Auth: &types.AuthCapabilities{
				Register: types.EndpointSpec{Method: "POST", Path: "/auth/register"},
				Login:    types.EndpointSpec{Method: "POST", Path: "/auth/login"},
				Me:       types.EndpointSpec{Method: "GET", Path: "/auth/me"},
			},
			RBAC: &types.RBACCapabilities{
				AdminPath:   "/admin/users",
				AdminMethod: "GET",
			},
		},
	}

	openAPIYAML := []byte(`openapi: 3.0.0
paths:
  /orders/{id}:
    get:
    delete:
  /v1/ghost:
    get:
  /items:
    get:
    post:
  /admin/users:
    get:
`)

	sourceFiles := map[string]string{
		"src/orders.controller.ts": `
import express from 'express';
const router = express.Router();
router.get('/orders/:orderId', (req, res) => res.json({}));
`,
		"internal/http/items.go": `
package http
import "net/http"
func Register(mux *http.ServeMux) {
	mux.HandleFunc("/items", h)
	mux.HandleFunc("/unlisted", h)
}
`,
	}

	inv := inventory.BuildInventory(m, openAPIYAML, "openapi.yaml", sourceFiles)
	if !inv.OpenAPILoaded || inv.OpenAPISource != "openapi.yaml" {
		t.Fatalf("expected OpenAPILoaded=true OpenAPISource=openapi.yaml, got %+v", inv)
	}

	byKey := make(map[string]types.APIOperation, len(inv.Operations))
	for _, op := range inv.Operations {
		byKey[inventory.OperationKey(op.Method, op.PathTemplate)] = op
	}

	assertOp := func(key string, wantSources []string, wantPublic, wantAdmin bool) {
		t.Helper()
		op, ok := byKey[key]
		if !ok {
			t.Fatalf("missing operation %q in inventory: %+v", key, inv.Operations)
		}
		if !slices.Equal(op.Sources, wantSources) {
			t.Errorf("%s sources = %v, want %v", key, op.Sources, wantSources)
		}
		if op.Public != wantPublic {
			t.Errorf("%s Public = %v, want %v", key, op.Public, wantPublic)
		}
		if op.Admin != wantAdmin {
			t.Errorf("%s Admin = %v, want %v", key, op.Admin, wantAdmin)
		}
	}

	assertOp("GET /health", []string{"manifest"}, true, false)
	assertOp("POST /auth/login", []string{"manifest"}, true, false)
	assertOp("GET /auth/me", []string{"manifest"}, false, false)
	assertOp("GET /orders/{}", []string{"openapi", "source"}, false, false)
	assertOp("DELETE /orders/{}", []string{"openapi"}, false, false)
	assertOp("GET /v1/ghost", []string{"openapi"}, false, false)
	assertOp("GET /items", []string{"openapi", "source"}, false, false)
	assertOp("POST /items", []string{"openapi", "source"}, false, false)
	assertOp("GET /admin/users", []string{"manifest", "openapi"}, false, true)
	assertOp("GET /unlisted", []string{"source"}, false, false)

	// MaterializeConcretePath: integer -> 1, UUID/string -> 00000000-0000-0000-0000-000000000001
	if got := inventory.MaterializeConcretePath("/orders/{id}", map[string]string{"id": "integer"}); got != "/orders/1" {
		t.Fatalf("MaterializeConcretePath(integer) = %q, want /orders/1", got)
	}
	if got := inventory.MaterializeConcretePath("/orders/{id}", map[string]string{"id": "string"}); got != "/orders/00000000-0000-0000-0000-000000000001" {
		t.Fatalf("MaterializeConcretePath(string) = %q, want /orders/00000000-0000-0000-0000-000000000001", got)
	}

	// Verify JSON OpenAPI path-level + operation-level parameter schema types drive ConcretePath.
	jsonDoc := []byte(`{
  "openapi": "3.0.0",
  "paths": {
    "/accounts/{acctId}/items/{id}": {
      "parameters": [
        { "name": "acctId", "in": "path", "schema": { "type": "string" } }
      ],
      "get": {
        "parameters": [
          { "name": "id", "in": "path", "schema": { "type": "integer" } }
        ]
      }
    }
  }
}`)
	jsonOps, err := inventory.ParseOpenAPIOperations(jsonDoc, m)
	if err != nil || len(jsonOps) != 1 {
		t.Fatalf("ParseOpenAPIOperations(JSON) failed: ops=%+v err=%v", jsonOps, err)
	}
	wantConcrete := "/accounts/00000000-0000-0000-0000-000000000001/items/1"
	if jsonOps[0].ConcretePath != wantConcrete {
		t.Fatalf("ConcretePath = %q, want %q", jsonOps[0].ConcretePath, wantConcrete)
	}

	// Verify YAML operation-level parameters are not clobbered by subsequent responses schema `type: string`.
	yamlWithResponses := []byte(`openapi: 3.0.0
paths:
  /invoices/{id}:
    get:
      parameters:
        - name: id
          in: path
          schema:
            type: integer
      responses:
        '200':
          content:
            application/json:
              schema:
                properties:
                  type: string
`)
	yamlRespOps, err := inventory.ParseOpenAPIOperations(yamlWithResponses, m)
	if err != nil || len(yamlRespOps) != 1 || yamlRespOps[0].ConcretePath != "/invoices/1" {
		t.Fatalf("expected YAML ConcretePath /invoices/1 preserved, got ops=%+v err=%v", yamlRespOps, err)
	}
}

func TestPolyglotExtractorsAndManifestOperations(t *testing.T) {
	m := types.BoilerplateManifest{
		Name:     "full-cap",
		Language: types.LangTypeScript,
		Capabilities: types.ManifestCapabilities{
			Health: types.EndpointSpec{Method: "GET", Path: "/health"},
			Auth: &types.AuthCapabilities{
				Register: types.EndpointSpec{Method: "POST", Path: "/auth/register"},
				Login:    types.EndpointSpec{Method: "POST", Path: "/auth/login"},
				Me:       types.EndpointSpec{Method: "GET", Path: "/auth/me"},
				Refresh:  &types.EndpointSpec{Method: "POST", Path: "/auth/refresh"},
			},
			CRUD:     &types.CRUDCapabilities{CollectionPath: "/items", ItemPath: "/items/{id}"},
			RBAC:     &types.RBACCapabilities{AdminPath: "/admin/audit", AdminMethod: "GET"},
			SSRFTest: &types.SSRFTestCapability{Enabled: true, Method: "POST", Path: "/webhook", URLField: "url"},
			GraphQL:  &types.GraphQLCapability{Enabled: true, Path: "/graphql"},
			Upload:   &types.UploadCapability{Enabled: true, Path: "/upload"},
		},
	}

	manOps := inventory.ExtractManifestOperations(m)
	manKeys := make(map[string]bool, len(manOps))
	for _, op := range manOps {
		manKeys[inventory.OperationKey(op.Method, op.PathTemplate)] = true
	}
	for _, want := range []string{
		"GET /health",
		"POST /auth/register",
		"POST /auth/login",
		"GET /auth/me",
		"POST /auth/refresh",
		"POST /items",
		"GET /items",
		"GET /items/{}",
		"PUT /items/{}",
		"PATCH /items/{}",
		"DELETE /items/{}",
		"GET /admin/audit",
		"POST /webhook",
		"POST /graphql",
		"POST /upload",
	} {
		if !manKeys[want] {
			t.Fatalf("missing manifest operation %q in %v", want, manKeys)
		}
	}

	files := map[string]string{
		"src/users.controller.ts": `
@Controller('users')
export class UsersController {
  @Get(':id')
  findOne() {}
  @Post()
  create() {}
}
`,
		"internal/http/routes.go": `
package http
func Routes(r Router, mux *http.ServeMux) {
	r.GET("/gin/items", listItems)
	mux.HandleFunc("PATCH /mux/items/{id}", patchItem)
}
`,
		"app/views.py": `
@app.route("/flask/items", methods=["GET", "POST"])
def items():
    pass
urlpatterns = [path("django/orders/<int:id>/", order_detail)]
`,
		"lib/web/router.ex": `
defmodule Web.Router do
  use Phoenix.Router
  scope "/api" do
    post "/tokens", TokenController, :create
  end
  get "/status", HealthController, :index
end
`,
	}

	srcOps := inventory.ExtractSourceOperations(files, m)
	srcKeys := make(map[string]bool, len(srcOps))
	for _, op := range srcOps {
		srcKeys[inventory.OperationKey(op.Method, op.PathTemplate)] = true
	}
	for _, want := range []string{
		"GET /users/{}",
		"POST /users",
		"GET /gin/items",
		"PATCH /mux/items/{}",
		"GET /flask/items",
		"POST /flask/items",
		"ANY /django/orders/{}",
		"POST /api/tokens",
		"GET /status",
	} {
		if !srcKeys[want] {
			t.Fatalf("missing extracted source operation %q in %v", want, srcKeys)
		}
	}
}

func TestOpenAPIYAMLColonAction_FourSpaceIndent_AndEmptyConfiguredFile(t *testing.T) {
	// 1. Path keys containing literal colons (/items/{id}:archive) must not be truncated.
	colonYAML := []byte(`openapi: 3.0.0
paths:
  /items/{id}:archive:
    post:
      responses:
        '200':
          description: archived
  "/orders/{id}:cancel":
    post:
      responses:
        '200':
          description: cancelled
`)
	colonOps, err := inventory.ParseOpenAPIOperations(colonYAML, types.BoilerplateManifest{})
	if err != nil {
		t.Fatalf("ParseOpenAPIOperations(colonYAML) failed: %v", err)
	}
	byKey := make(map[string]types.APIOperation, len(colonOps))
	for _, op := range colonOps {
		byKey[inventory.OperationKey(op.Method, op.PathTemplate)] = op
	}
	archiveOp, ok := byKey["POST /items/{}:archive"]
	if !ok {
		t.Fatalf("expected POST /items/{}:archive without colon truncation, got %+v", colonOps)
	}
	if archiveOp.ConcretePath != "/items/00000000-0000-0000-0000-000000000001:archive" {
		t.Fatalf("unexpected ConcretePath for /items/{id}:archive: %q", archiveOp.ConcretePath)
	}
	if _, ok := byKey["POST /orders/{}:cancel"]; !ok {
		t.Fatalf("expected quoted POST /orders/{}:cancel, got %+v", colonOps)
	}

	// 2. 4-space indented YAML parameters are detected dynamically instead of hardcoding +2.
	fourSpaceYAML := []byte(`openapi: 3.0.0
paths:
    /invoices/{id}:
        get:
            summary: Get invoice
            parameters:
                - name: id
                  in: path
                  schema:
                      type: integer
            responses:
                '200':
                    description: ok
`)
	fourOps, err := inventory.ParseOpenAPIOperations(fourSpaceYAML, types.BoilerplateManifest{})
	if err != nil || len(fourOps) != 1 {
		t.Fatalf("ParseOpenAPIOperations(fourSpaceYAML) failed: ops=%+v err=%v", fourOps, err)
	}
	if fourOps[0].PathTemplate != "/invoices/{}" || fourOps[0].ConcretePath != "/invoices/1" {
		t.Fatalf("expected 4-space indented integer id materialized as /invoices/1, got %+v", fourOps[0])
	}

	// 3. Explicit 0-byte local ConfiguredURL fails closed without falling through to HTTP BaseURL,
	// while local auto-discovery skips empty candidates.
	targetDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(targetDir, "specs"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(targetDir, "specs", "empty.json"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(targetDir, "openapi.json"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	fallbackYAML := "openapi: 3.0.0\npaths:\n  /health:\n    get:\n"
	if err := os.WriteFile(filepath.Join(targetDir, "openapi.yaml"), []byte(fallbackYAML), 0o644); err != nil {
		t.Fatal(err)
	}

	httpHits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		httpHits++
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"openapi":"3.0.0","paths":{"/from-http":{"get":{}}}}`))
	}))
	defer srv.Close()

	doc, _, missing, err := inventory.LoadOpenAPISpec(context.Background(), inventory.LoadOpenAPIOptions{
		TargetDir:     targetDir,
		BaseURL:       srv.URL,
		ConfiguredURL: "/specs/empty.json",
	})
	if len(doc) != 0 || !missing || err == nil {
		t.Fatalf("expected 0-byte explicit ConfiguredURL to fail closed, got len=%d missing=%v err=%v", len(doc), missing, err)
	}
	if httpHits != 0 {
		t.Fatalf("expected 0 HTTP requests when explicit local ConfiguredURL is 0 bytes, got %d", httpHits)
	}

	autoDoc, autoSrc, autoMissing, autoErr := inventory.LoadOpenAPISpec(context.Background(), inventory.LoadOpenAPIOptions{
		TargetDir: targetDir,
	})
	if autoErr != nil || autoMissing || autoSrc != "openapi.yaml" || string(autoDoc) != fallbackYAML {
		t.Fatalf("expected auto-discovery to skip 0-byte openapi.json and load openapi.yaml, got src=%q missing=%v err=%v", autoSrc, autoMissing, autoErr)
	}
}
