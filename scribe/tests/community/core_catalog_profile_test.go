package scan

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/SiriusScan/app-scanner/internal/scribe"
)

func TestPublishedCoreCatalog(t *testing.T) {
	root := strings.TrimSpace(os.Getenv("CORE_CATALOG_REPO"))
	if root == "" {
		root = strings.TrimSpace(os.Getenv("OBSERVATION_REPO"))
	}
	if root == "" {
		t.Fatal("CORE_CATALOG_REPO (or OBSERVATION_REPO) must be set to the catalog repository root")
	}

	expectedIDs := []string{
		"cve-2026-142748",
		"data-service-policy",
		"directory-policy",
		"email-domain-policy",
		"file-service-policy",
		"ftp-capabilities",
		"http-app-release",
		"http-container-release",
		"http-content-exposure",
		"http-response-extras",
		"http-response-policy",
		"http-runtime-release",
		"http-server-release",
		"management-read-policy",
		"mqtt-policy",
		"mysql-greeting",
		"published-server-info",
		"rfb-security",
		"service-exposure",
		"web-published-release",
	}

	removedIDs := []string{
		// Tier 1: zero-risk inventory
		"cups-info",
		"flume-master-info",
		"hadoop-datanode-info",
		"hadoop-jobtracker-info",
		"hadoop-secondary-namenode-info",
		"hadoop-tasktracker-info",
		"hbase-region-info",
		"http-apache-negotiation",
		"http-comments-displayer",
		"http-devframework",
		"http-errors",
		"http-gitweb-projects-enum",
		"http-methods",
		"http-referer-checker",
		"http-robots-txt",
		"http-sitemap-generator",
		"http-webdav-scan",
		"smtp-strangeport",
		"ssl-cert-intaddr",
		"unusual-port",
		// Tier 2: superseded by policy modules
		"hadoop-namenode-info",
		"hbase-master-info",
		"http-apache-server-status",
		"http-auth",
		"http-auth-finder",
		"http-bigip-cookie",
		"http-cors",
		"http-cross-domain-policy",
		"http-internal-ip-disclosure",
		"http-ls",
	}

	// Parse manifest.json directly so stale or mismatched digests cannot be masked
	// by catalog fallback hashing.
	manifestBytes, err := os.ReadFile(filepath.Join(root, "scribe", "manifest.json"))
	if err != nil {
		t.Fatalf("read manifest.json: %v", err)
	}
	var manifest struct {
		SchemaVersion int `json:"schema_version"`
		Modules       map[string]struct {
			ID               string `json:"id"`
			Path             string `json:"path"`
			SHA256           string `json:"sha256"`
			EnabledByDefault bool   `json:"enabled_by_default"`
		} `json:"modules"`
	}
	if err := json.Unmarshal(manifestBytes, &manifest); err != nil {
		t.Fatalf("parse manifest.json: %v", err)
	}
	manifestIDs := make([]string, 0, len(manifest.Modules))
	for id := range manifest.Modules {
		manifestIDs = append(manifestIDs, id)
	}
	slices.Sort(manifestIDs)
	if !slices.Equal(manifestIDs, expectedIDs) {
		t.Fatalf("manifest module set mismatch:\n got:  %v\n want: %v", manifestIDs, expectedIDs)
	}

	for _, id := range expectedIDs {
		entry := manifest.Modules[id]
		if entry.ID != id {
			t.Fatalf("manifest entry %q has mismatched id %q", id, entry.ID)
		}
		wantPath := "scribe/" + id + ".lua"
		if entry.Path != wantPath {
			t.Fatalf("manifest entry %q has path %q, want %q", id, entry.Path, wantPath)
		}
		if entry.EnabledByDefault {
			t.Fatalf("manifest entry %q has enabled_by_default=true, want false", id)
		}
		diskBytes, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(entry.Path)))
		if err != nil {
			t.Fatalf("read module %q from disk: %v", id, err)
		}
		sum := sha256.Sum256(diskBytes)
		actualSHA := hex.EncodeToString(sum[:])
		if strings.ToLower(strings.TrimSpace(entry.SHA256)) != actualSHA {
			t.Fatalf("manifest sha256 mismatch for %q: manifest=%q disk=%q", id, entry.SHA256, actualSHA)
		}
	}

	catalog := scribe.NewCatalog(root, nil)
	if err := catalog.Refresh(context.Background()); err != nil {
		t.Fatalf("catalog refresh: %v", err)
	}

	loaded := catalog.Modules()
	loadedIDs := make([]string, 0, len(loaded))
	for _, mod := range loaded {
		loadedIDs = append(loadedIDs, mod.ID)
		if mod.EnabledByDefault {
			t.Fatalf("loaded module %q has EnabledByDefault=true, want false", mod.ID)
		}
		entry := manifest.Modules[mod.ID]
		if mod.SHA256 != strings.ToLower(strings.TrimSpace(entry.SHA256)) {
			t.Fatalf("loaded module %q sha256=%q does not match manifest=%q", mod.ID, mod.SHA256, entry.SHA256)
		}
	}
	if !slices.Equal(loadedIDs, expectedIDs) {
		t.Fatalf("catalog module set mismatch:\n got:  %v\n want: %v", loadedIDs, expectedIDs)
	}
	if defaults := catalog.Defaults(); len(defaults) != 0 {
		t.Fatalf("expected 0 default-on modules, got %v", defaults)
	}

	for _, removed := range removedIDs {
		if _, found := catalog.Lookup(removed); found {
			t.Fatalf("removed legacy NSE module %q is still present in catalog", removed)
		}
	}

	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatalf("new runner: %v", err)
	}
	defer runner.Close()

	manager := &ScanManager{
		logger: &memoryScanLogger{},
		scribe: &scribeRuntime{catalog: catalog, runner: runner},
	}
	profile := Template{}
	for _, id := range expectedIDs {
		profile.EnabledScripts = append(profile.EnabledScripts, "scribe:"+id)
	}
	plan := admit(t, profile, manager.scribeResolver())
	if !slices.Equal(plan.scribeSelection, expectedIDs) || len(plan.droppedScribe) != 0 || len(plan.scriptSelection) != 0 {
		t.Fatalf("admission mismatch: selected=%v dropped=%v nse=%v", plan.scribeSelection, plan.droppedScribe, plan.scriptSelection)
	}

	t.Logf("verified %d published core catalog modules (0 defaults, 0 removed legacy IDs, 0 dropped at admission)", len(plan.scribeSelection))
}
