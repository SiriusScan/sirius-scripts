package scan

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/SiriusScan/app-scanner/internal/scribe"
	"github.com/SiriusScan/go-api/sirius"
)

func TestHTTPAppReleaseReviewSavedProfile(t *testing.T) {
	ctx := context.Background()
	t.Setenv("SIRIUS_API_KEY", "fixture-key")
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	catalog := scribe.NewCatalog(os.Getenv("HTTP_APP_RELEASE_REPO"), nil)
	if err := catalog.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()

	const (
		canaryClusterName = "canary-prod-es-cluster"
		canaryNodeName    = "canary-es-node-01.internal"
		canaryClusterUUID = "canary-es-uuid-deadbeef"
		canaryCouchUUID   = "canary-couch-uuid-9876"
		canarySolrHome    = "/srv/canary/solr-secrets/data"
		canaryGrafanaUser = "canary.admin@corp.local"
		canaryKibanaNode  = "canary-kibana-host-07"
		canaryKibanaUUID  = "canary-kbn-uuid-4321"
	)

	esBody := func(ver string, tagline string, snapshot bool, flavor string, buildType string) string {
		return fmt.Sprintf(
			`{"name":%q,"cluster_name":%q,"cluster_uuid":%q,"version":{"number":%q,"build_flavor":%q,"build_type":%q,"build_hash":"abc123","build_date":"2026-01-15T00:00:00Z","build_snapshot":%t,"lucene_version":"9.12.0"},"tagline":%q}`,
			canaryNodeName, canaryClusterName, canaryClusterUUID, ver, flavor, buildType, snapshot, tagline,
		)
	}

	// A published 8.18.0 GA root response that also satisfies the lifecycle
	// evidence rules, so one GET / yields both the EOL row and the CVE review.
	esLifecycleBody := fmt.Sprintf(
		`{"name":%q,"cluster_name":%q,"cluster_uuid":"mJt0P152S32PusgZ4SlxUw","version":{"number":"8.18.0","build_flavor":"default","build_type":"docker","build_hash":"04e979aa50b657bebd4a0937389308de82c2bdad","build_date":"2025-04-10T10:09:16.444104780Z","build_snapshot":false,"lucene_version":"9.12.1","minimum_wire_compatibility_version":"7.17.0","minimum_index_compatibility_version":"7.0.0"},"tagline":"You Know, for Search"}`,
		canaryNodeName, canaryClusterName,
	)

	// Kibana 8.x reports every plugin status; real responses exceed 16 KiB.
	kibanaLargeStatusBody := func(ver string) string {
		var plugins strings.Builder
		for i := range 400 {
			if i > 0 {
				plugins.WriteByte(',')
			}
			fmt.Fprintf(&plugins, `"plugin%03d":{"level":"available","summary":"All services are available"}`, i)
		}
		return fmt.Sprintf(
			`{"name":%q,"uuid":%q,"version":{"number":%q,"build_hash":"abc123","build_number":78901,"build_snapshot":false},"status":{"overall":{"level":"available","summary":"All services are available"},"core":{},"plugins":{%s}}}`,
			canaryKibanaNode, canaryKibanaUUID, ver, plugins.String(),
		)
	}

	couchBody := func(ver string, vendor string) string {
		return fmt.Sprintf(
			`{"couchdb":"Welcome","version":%q,"git_sha":"abcdef12","uuid":%q,"features":["access-ready"],"vendor":{"name":%q}}`,
			ver, canaryCouchUUID, vendor,
		)
	}

	solrBody := func(ver string) string {
		return fmt.Sprintf(
			`{"responseHeader":{"status":0,"QTime":4},"mode":"std","solr_home":%q,"lucene":{"solr-spec-version":%q,"solr-impl-version":"%s abcdef - jenkins - 2021-01-01 00:00:00","lucene-spec-version":%q}}`,
			canarySolrHome, ver, ver, ver,
		)
	}

	grafanaHealthBody := func(ver string) string {
		return fmt.Sprintf(`{"commit":"a1b2c3d4e5","database":"ok","version":%q}`, ver)
	}

	grafanaLoginHTML := func(ver string) string {
		return fmt.Sprintf(
			`<!DOCTYPE html><html lang="en"><head><title>Grafana</title></head><body><script>window.grafanaBootData = {"user":{"isSignedIn":false,"login":%q,"email":%q},"settings":{"buildInfo":{"edition":"Open Source","version":%q,"commit":"deadbeef","env":"production"}}};</script></body></html>`,
			"canary-user", canaryGrafanaUser, ver,
		)
	}

	kibanaStatusBody := func(ver string, snapshot bool) string {
		return fmt.Sprintf(
			`{"name":%q,"uuid":%q,"version":{"number":%q,"build_hash":"abc123","build_number":78901,"build_snapshot":%t},"status":{"overall":{"state":"green","title":"Green"}}}`,
			canaryKibanaNode, canaryKibanaUUID, ver, snapshot,
		)
	}

	ofbizHTML := func(verHTML string) string {
		return fmt.Sprintf(
			`<!DOCTYPE html><html><head><title>OFBiz Web Tools</title></head><body><form method="post" action="/webtools/control/login"><input type="text" name="USERNAME"/><input type="password" name="PASSWORD"/></form><div id="footer"><span>Copyright (c) 2001-2026 The Apache Software Foundation - <a href="https://www.apache.org">www.apache.org</a></span><span>Powered by <a href="http://ofbiz.apache.org" target="_blank">Apache OFBiz.</a> %s</span></div></body></html>`,
			verHTML,
		)
	}

	for _, tc := range []struct {
		name           string
		product        string
		pathArg        string
		wantURI        string
		status         int
		contentType    string
		headers        map[string]string
		body           string
		wrongPort      bool
		forgedArg      string
		wantCVEs       []string
		wantVersion    string
		wantZeroDial   bool
		wantRejectPlan bool
		wantEOL        bool
	}{
		// --- Elasticsearch (1 CVE: CVE-2026-78605) ---
		{
			name:        "elasticsearch 8.18.0 affected with deb build_type",
			product:     "elasticsearch",
			wantURI:     "/",
			status:      http.StatusOK,
			contentType: "application/json; charset=UTF-8",
			headers:     map[string]string{"X-Elastic-Product": "Elasticsearch"},
			body:        esBody("8.18.0", "You Know, for Search", false, "default", "deb"),
			wantCVEs:    []string{"CVE-2026-78605"},
			wantVersion: "8.18.0",
		},
		{
			name:        "elasticsearch 9.5.0 exact affected",
			product:     "elasticsearch",
			wantURI:     "/",
			status:      http.StatusOK,
			contentType: "application/json",
			headers:     map[string]string{"X-Elastic-Product": "Elasticsearch"},
			body:        esBody("9.5.0", "You Know, for Search", false, "default", "tar"),
			wantCVEs:    []string{"CVE-2026-78605"},
			wantVersion: "9.5.0",
		},
		{
			name:        "elasticsearch 9.4.4 affected",
			product:     "elasticsearch",
			wantURI:     "/",
			status:      http.StatusOK,
			contentType: "application/json",
			body:        esBody("9.4.4", "You Know, for Search", false, "default", "docker"),
			wantCVEs:    []string{"CVE-2026-78605"},
			wantVersion: "9.4.4",
		},
		{
			name:        "elasticsearch lifecycle and review share one root response",
			product:     "elasticsearch",
			wantURI:     "/",
			status:      http.StatusOK,
			contentType: "application/json",
			headers:     map[string]string{"X-Elastic-Product": "Elasticsearch"},
			body:        esLifecycleBody,
			wantCVEs:    []string{"CVE-2026-78605"},
			wantVersion: "8.18.0",
			wantEOL:     true,
		},
		{
			name:        "elasticsearch 8.19.20 patched boundary",
			product:     "elasticsearch",
			wantURI:     "/",
			status:      http.StatusOK,
			contentType: "application/json",
			headers:     map[string]string{"X-Elastic-Product": "Elasticsearch"},
			body:        esBody("8.19.20", "You Know, for Search", false, "default", "tar"),
		},
		{
			name:        "elasticsearch 9.4.5 patched boundary",
			product:     "elasticsearch",
			wantURI:     "/",
			status:      http.StatusOK,
			contentType: "application/json",
			body:        esBody("9.4.5", "You Know, for Search", false, "default", "tar"),
		},
		{
			name:        "elasticsearch 9.5.1 patched boundary",
			product:     "elasticsearch",
			wantURI:     "/",
			status:      http.StatusOK,
			contentType: "application/json",
			body:        esBody("9.5.1", "You Know, for Search", false, "default", "tar"),
		},
		{
			name:        "elasticsearch 8.17.10 below range",
			product:     "elasticsearch",
			wantURI:     "/",
			status:      http.StatusOK,
			contentType: "application/json",
			body:        esBody("8.17.10", "You Know, for Search", false, "default", "tar"),
		},
		{
			name:        "elasticsearch opensearch masquerade rejected",
			product:     "elasticsearch",
			wantURI:     "/",
			status:      http.StatusOK,
			contentType: "application/json",
			body:        esBody("9.5.0", "The OpenSearch Project: https://opensearch.org/", false, "default", "tar"),
		},
		{
			name:        "elasticsearch build_snapshot prerelease rejected",
			product:     "elasticsearch",
			wantURI:     "/",
			status:      http.StatusOK,
			contentType: "application/json",
			headers:     map[string]string{"X-Elastic-Product": "Elasticsearch"},
			body:        esBody("9.5.0", "You Know, for Search", true, "default", "tar"),
		},
		{
			name:        "elasticsearch custom build_flavor backport rejected",
			product:     "elasticsearch",
			wantURI:     "/",
			status:      http.StatusOK,
			contentType: "application/json",
			headers:     map[string]string{"X-Elastic-Product": "Elasticsearch"},
			body:        esBody("9.5.0", "You Know, for Search", false, "custom", "tar"),
		},

		// --- Apache CouchDB (2 CVEs: CVE-2022-24706, CVE-2020-1955) ---
		{
			name:        "couchdb 3.0.0 multi-cve affected",
			product:     "couchdb",
			wantURI:     "/",
			status:      http.StatusOK,
			contentType: "application/json",
			headers:     map[string]string{"Server": "CouchDB/3.0.0 (Erlang OTP/22)"},
			body:        couchBody("3.0.0", "The Apache Software Foundation"),
			wantCVEs:    []string{"CVE-2020-1955", "CVE-2022-24706"},
			wantVersion: "3.0.0",
		},
		{
			name:        "couchdb 3.2.1 single-cve affected",
			product:     "couchdb",
			wantURI:     "/",
			status:      http.StatusOK,
			contentType: "application/json",
			body:        couchBody("3.2.1", "The Apache Software Foundation"),
			wantCVEs:    []string{"CVE-2022-24706"},
			wantVersion: "3.2.1",
		},
		{
			name:        "couchdb 3.2.2 patched boundary",
			product:     "couchdb",
			wantURI:     "/",
			status:      http.StatusOK,
			contentType: "application/json",
			body:        couchBody("3.2.2", "The Apache Software Foundation"),
		},
		{
			name:        "couchdb distro vendor backport rejected",
			product:     "couchdb",
			wantURI:     "/",
			status:      http.StatusOK,
			contentType: "application/json",
			body:        couchBody("3.2.1", "Ubuntu"),
		},

		// --- Apache Solr (8 CVEs) ---
		{
			name:        "solr 6.6.1 multi-cve 7 matches",
			product:     "solr",
			wantURI:     "/solr/admin/info/system?wt=json",
			status:      http.StatusOK,
			contentType: "application/json;charset=utf-8",
			body:        solrBody("6.6.1"),
			wantCVEs:    []string{"CVE-2017-12629", "CVE-2019-0192", "CVE-2020-13957", "CVE-2021-27905", "CVE-2021-29262", "CVE-2021-29943", "CVE-2021-44548"},
			wantVersion: "6.6.1",
		},
		{
			name:        "solr 8.2.0 multi-cve 6 matches including exact",
			product:     "solr",
			wantURI:     "/solr/admin/info/system?wt=json",
			status:      http.StatusOK,
			contentType: "application/json",
			body:        solrBody("8.2.0"),
			wantCVEs:    []string{"CVE-2019-12409", "CVE-2020-13957", "CVE-2021-27905", "CVE-2021-29262", "CVE-2021-29943", "CVE-2021-44548"},
			wantVersion: "8.2.0",
		},
		{
			name:        "solr 8.8.2 boundary single match",
			product:     "solr",
			wantURI:     "/solr/admin/info/system?wt=json",
			status:      http.StatusOK,
			contentType: "text/plain; charset=UTF-8",
			body:        solrBody("8.8.2"),
			wantCVEs:    []string{"CVE-2021-44548"},
			wantVersion: "8.8.2",
		},
		{
			name:        "solr custom path appends wt=json",
			product:     "solr",
			pathArg:     "/proxy/solr/admin/info/system",
			wantURI:     "/proxy/solr/admin/info/system?wt=json",
			status:      http.StatusOK,
			contentType: "application/json",
			body:        solrBody("8.1.1"),
			wantCVEs:    []string{"CVE-2019-12409", "CVE-2020-13957", "CVE-2021-27905", "CVE-2021-29262", "CVE-2021-29943", "CVE-2021-44548"},
			wantVersion: "8.1.1",
		},
		{
			name:        "solr 8.11.1 patched boundary",
			product:     "solr",
			wantURI:     "/solr/admin/info/system?wt=json",
			status:      http.StatusOK,
			contentType: "application/json",
			body:        solrBody("8.11.1"),
		},

		// --- Grafana (2 CVEs: CVE-2026-27880, CVE-2025-41115) ---
		{
			name:        "grafana health 12.0.5 multi-cve",
			product:     "grafana",
			wantURI:     "/api/health",
			status:      http.StatusOK,
			contentType: "application/json",
			body:        grafanaHealthBody("12.0.5"),
			wantCVEs:    []string{"CVE-2025-41115", "CVE-2026-27880"},
			wantVersion: "12.0.5",
		},
		{
			name:        "grafana health 12.3.6 single-cve",
			product:     "grafana",
			wantURI:     "/api/health",
			status:      http.StatusOK,
			contentType: "application/json",
			body:        grafanaHealthBody("12.3.6"),
			wantCVEs:    []string{"CVE-2026-27880"},
			wantVersion: "12.3.6",
		},
		{
			name:        "grafana login bootData html 12.1.10 without leaking user",
			product:     "grafana",
			pathArg:     "/login",
			wantURI:     "/login",
			status:      http.StatusOK,
			contentType: "text/html; charset=utf-8",
			body:        grafanaLoginHTML("12.1.10"),
			wantCVEs:    []string{"CVE-2025-41115", "CVE-2026-27880"},
			wantVersion: "12.1.10",
		},
		{
			name:        "grafana 12.2.1 patched boundary",
			product:     "grafana",
			wantURI:     "/api/health",
			status:      http.StatusOK,
			contentType: "application/json",
			body:        grafanaHealthBody("12.2.1"),
		},
		{
			name:        "grafana 12.4.0 patched boundary",
			product:     "grafana",
			wantURI:     "/api/health",
			status:      http.StatusOK,
			contentType: "application/json",
			body:        grafanaHealthBody("12.4.0"),
		},
		{
			name:        "grafana unattributed generic health json rejected",
			product:     "grafana",
			wantURI:     "/api/health",
			status:      http.StatusOK,
			contentType: "application/json",
			body:        `{"status":"ok","version":"12.0.5"}`,
		},

		// --- Kibana (2 CVEs: CVE-2026-33463, CVE-2018-17246) ---
		{
			name:        "kibana api status 8.19.15 affected",
			product:     "kibana",
			wantURI:     "/api/status",
			status:      http.StatusOK,
			contentType: "application/json",
			headers:     map[string]string{"Kbn-Name": "kibana", "Kbn-Version": "8.19.15"},
			body:        kibanaStatusBody("8.19.15", false),
			wantCVEs:    []string{"CVE-2026-33463"},
			wantVersion: "8.19.15",
		},
		{
			name:        "kibana login header 6.4.2 affected",
			product:     "kibana",
			pathArg:     "/login",
			wantURI:     "/login",
			status:      http.StatusOK,
			contentType: "text/html; charset=utf-8",
			headers:     map[string]string{"Kbn-Name": "kibana", "Kbn-Version": "6.4.2"},
			body:        `<!DOCTYPE html><html><head><title>Elastic</title></head><body><kbn-injected-metadata></kbn-injected-metadata></body></html>`,
			wantCVEs:    []string{"CVE-2018-17246"},
			wantVersion: "6.4.2",
		},
		{
			name:        "kibana large api status beyond 16 KiB affected",
			product:     "kibana",
			wantURI:     "/api/status",
			status:      http.StatusOK,
			contentType: "application/json",
			headers:     map[string]string{"Kbn-Name": "kibana", "Kbn-Version": "8.19.15"},
			body:        kibanaLargeStatusBody("8.19.15"),
			wantCVEs:    []string{"CVE-2026-33463"},
			wantVersion: "8.19.15",
		},
		{
			name:        "kibana 8.19.16 patched boundary",
			product:     "kibana",
			wantURI:     "/api/status",
			status:      http.StatusOK,
			contentType: "application/json",
			headers:     map[string]string{"Kbn-Name": "kibana", "Kbn-Version": "8.19.16"},
			body:        kibanaStatusBody("8.19.16", false),
		},
		{
			name:        "kibana 9.3.5 patched boundary",
			product:     "kibana",
			wantURI:     "/api/status",
			status:      http.StatusOK,
			contentType: "application/json",
			headers:     map[string]string{"Kbn-Name": "kibana", "Kbn-Version": "9.3.5"},
			body:        kibanaStatusBody("9.3.5", false),
		},
		{
			name:        "kibana conflicting header and body version rejected",
			product:     "kibana",
			wantURI:     "/api/status",
			status:      http.StatusOK,
			contentType: "application/json",
			headers:     map[string]string{"Kbn-Name": "kibana", "Kbn-Version": "8.19.15"},
			body:        kibanaStatusBody("8.19.16", false),
		},
		{
			name:        "kibana opensearch-dashboards rejected",
			product:     "kibana",
			pathArg:     "/login",
			wantURI:     "/login",
			status:      http.StatusOK,
			contentType: "text/html",
			headers:     map[string]string{"Kbn-Name": "opensearch-dashboards", "Kbn-Version": "8.19.15"},
			body:        `<html></html>`,
		},

		// --- Apache OFBiz (1 CVE: CVE-2024-45195) ---
		{
			name:        "ofbiz footer version 18.12.15 affected",
			product:     "ofbiz",
			wantURI:     "/webtools/control/main",
			status:      http.StatusOK,
			contentType: "text/html; charset=utf-8",
			body:        ofbizHTML("18.12.15"),
			wantCVEs:    []string{"CVE-2024-45195"},
			wantVersion: "18.12.15",
		},
		{
			name:        "ofbiz footer Release 18.12.15 affected",
			product:     "ofbiz",
			wantURI:     "/webtools/control/main",
			status:      http.StatusOK,
			contentType: "text/html",
			body:        ofbizHTML("Release 18.12.15"),
			wantCVEs:    []string{"CVE-2024-45195"},
			wantVersion: "18.12.15",
		},
		{
			name:        "ofbiz footer 18.12.16 patched boundary",
			product:     "ofbiz",
			wantURI:     "/webtools/control/main",
			status:      http.StatusOK,
			contentType: "text/html",
			body:        ofbizHTML("18.12.16"),
		},
		{
			name:        "ofbiz footer missing version returns unknown",
			product:     "ofbiz",
			wantURI:     "/webtools/control/main",
			status:      http.StatusOK,
			contentType: "text/html",
			body:        ofbizHTML(""),
		},
		{
			name:        "ofbiz 2-part ambiguous version rejected",
			product:     "ofbiz",
			wantURI:     "/webtools/control/main",
			status:      http.StatusOK,
			contentType: "text/html",
			body:        ofbizHTML("18.12"),
		},
		{
			name:        "ofbiz uncorroborated prose rejected",
			product:     "ofbiz",
			wantURI:     "/webtools/control/main",
			status:      http.StatusOK,
			contentType: "text/html",
			body:        `<html><body><p>Blog post mentioning Apache OFBiz 18.12.15</p></body></html>`,
		},

		// --- Auth-gated 401/403, truncation, backports, prereleases, cross-product, forged ---
		{
			name:        "kibana 401 unauthorized rejected even with headers",
			product:     "kibana",
			pathArg:     "/login",
			wantURI:     "/login",
			status:      http.StatusUnauthorized,
			contentType: "text/html",
			headers:     map[string]string{"Kbn-Name": "kibana", "Kbn-Version": "8.19.15"},
			body:        `Unauthorized`,
		},
		{
			name:        "solr 403 forbidden rejected",
			product:     "solr",
			wantURI:     "/solr/admin/info/system?wt=json",
			status:      http.StatusForbidden,
			contentType: "application/json",
			body:        `{"error":{"msg":"Forbidden","code":403}}`,
		},
		{
			name:        "truncated oversized body rejected",
			product:     "couchdb",
			wantURI:     "/",
			status:      http.StatusOK,
			contentType: "application/json",
			body:        `{"couchdb":"Welcome","version":"3.0.0","pad":"` + strings.Repeat("a", 1100000) + `"}`,
		},
		{
			name:        "backport ubuntu token rejected",
			product:     "elasticsearch",
			wantURI:     "/",
			status:      http.StatusOK,
			contentType: "application/json",
			headers:     map[string]string{"X-Elastic-Product": "Elasticsearch"},
			body:        esBody("8.18.0-ubuntu1", "You Know, for Search", false, "default", "tar"),
		},
		{
			name:        "backport grafana +security-01 rejected",
			product:     "grafana",
			wantURI:     "/api/health",
			status:      http.StatusOK,
			contentType: "application/json",
			body:        grafanaHealthBody("12.1.10+security-01"),
		},
		{
			name:        "backport debian tilde token rejected",
			product:     "couchdb",
			wantURI:     "/",
			status:      http.StatusOK,
			contentType: "application/json",
			body:        couchBody("3.2.1~deb12u1", "The Apache Software Foundation"),
		},
		{
			name:        "prerelease -rc1 rejected",
			product:     "elasticsearch",
			wantURI:     "/",
			status:      http.StatusOK,
			contentType: "application/json",
			headers:     map[string]string{"X-Elastic-Product": "Elasticsearch"},
			body:        esBody("8.18.0-rc1", "You Know, for Search", false, "default", "tar"),
		},
		{
			name:        "prerelease -SNAPSHOT rejected",
			product:     "solr",
			wantURI:     "/solr/admin/info/system?wt=json",
			status:      http.StatusOK,
			contentType: "application/json",
			body:        solrBody("8.8.1-SNAPSHOT"),
		},
		{
			name:        "cross-product kibana against elasticsearch rejected",
			product:     "kibana",
			pathArg:     "/",
			wantURI:     "/",
			status:      http.StatusOK,
			contentType: "application/json",
			headers:     map[string]string{"X-Elastic-Product": "Elasticsearch"},
			body:        esBody("8.18.0", "You Know, for Search", false, "default", "tar"),
		},
		{
			name:        "cross-product elasticsearch against couchdb rejected",
			product:     "elasticsearch",
			wantURI:     "/",
			status:      http.StatusOK,
			contentType: "application/json",
			body:        couchBody("3.0.0", "The Apache Software Foundation"),
		},
		{
			name:        "cross-product solr against grafana rejected",
			product:     "solr",
			pathArg:     "/api/health",
			wantURI:     "/api/health?wt=json",
			status:      http.StatusOK,
			contentType: "application/json",
			body:        grafanaHealthBody("8.2.0"),
		},
		{
			// An unpinned endpoint keeps the module's default lifecycle request.
			name:        "wrong endpoint gets only the default lifecycle request",
			product:     "elasticsearch",
			wrongPort:   true,
			wantURI:     "/",
			status:      http.StatusOK,
			contentType: "application/json",
			headers:     map[string]string{"X-Elastic-Product": "Elasticsearch"},
			body:        esBody("8.18.0", "You Know, for Search", false, "default", "tar"),
		},
		{
			name:        "wrong endpoint never sends the review path",
			product:     "solr",
			wrongPort:   true,
			wantURI:     "/",
			status:      http.StatusOK,
			contentType: "application/json",
			body:        solrBody("6.6.1"),
		},
		{
			name:           "forged policy argument rejected before dial",
			product:        "elasticsearch",
			forgedArg:      `,"observed_release":"8.18.0","backport_risk":false`,
			wantRejectPlan: true,
			wantZeroDial:   true,
		},
		{
			name:           "query string in path rejected before dial",
			product:        "solr",
			pathArg:        "/solr/admin/info/system?wt=json",
			wantRejectPlan: true,
			wantZeroDial:   true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var hits atomic.Int32
			var badURI atomic.Value
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				if tc.wantURI != "" && r.URL.RequestURI() != tc.wantURI {
					badURI.Store(fmt.Sprintf("got URI %q, want %q", r.URL.RequestURI(), tc.wantURI))
				}
				for k, v := range tc.headers {
					w.Header().Set(k, v)
				}
				if tc.contentType != "" {
					w.Header().Set("Content-Type", tc.contentType)
				}
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()
			u, _ := url.Parse(srv.URL)
			port, _ := strconv.Atoi(u.Port())

			// The decoy is not pinned, so it receives only the default lifecycle GET /.
			var decoyHits atomic.Int32
			var decoyBadURI atomic.Value
			decoy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				decoyHits.Add(1)
				if r.Method != http.MethodGet || r.URL.RequestURI() != "/" {
					decoyBadURI.Store(fmt.Sprintf("decoy got %s %q", r.Method, r.URL.RequestURI()))
				}
				w.WriteHeader(http.StatusOK)
			}))
			defer decoy.Close()
			du, _ := url.Parse(decoy.URL)
			decoyPort, _ := strconv.Atoi(du.Port())

			kv := &fakeKVStore{data: map[string]string{"scan:http-mw-rel": encodeTestScan(t, activeTestScan("http-mw-rel", 1))}}
			submitted := make(chan SourcedHostRequest, 8)
			api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var request SourcedHostRequest
				if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				submitted <- request
				w.WriteHeader(http.StatusOK)
			}))
			defer api.Close()

			manager := &ScanManager{
				ctx: ctx, currentScanID: "http-mw-rel", apiBaseURL: api.URL, apiHTTPClient: api.Client(),
				scanUpdater: &ScanUpdater{kvStore: kv, keyed: true}, kvStore: kv, logger: &memoryScanLogger{},
				scribe: &scribeRuntime{catalog: catalog, runner: runner},
			}

			selectedPort := port
			if tc.wrongPort {
				selectedPort = 1
			}
			extra := ""
			if tc.pathArg != "" {
				extra += fmt.Sprintf(`,"review_path":%q`, tc.pathArg)
			}
			if tc.forgedArg != "" {
				extra += tc.forgedArg
			}

			var profile Template
			raw := fmt.Appendf(nil, `{
				"id":"http-mw-rel","name":"HTTP application release review","type":"custom",
				"enabled_scripts":["scribe:http-app-release"],
				"scan_options":{"scan_types":["vulnerability"]},
				"scribe_policy_args":{"http-app-release":{
					"endpoint_ip":"127.0.0.1","endpoint_port":%d,"review_product":%q%s}}
			}`, selectedPort, tc.product, extra)
			if err := json.Unmarshal(raw, &profile); err != nil {
				t.Fatal(err)
			}
			templates := NewTemplateManager(kv)
			if err := templates.CreateTemplate(ctx, &profile); err != nil {
				t.Fatal(err)
			}
			plan, err := resolveScanPlanWithModules(ctx, ScanOptions{TemplateID: profile.ID}, templates.GetTemplate, manager.scribeResolver(), nil)
			if tc.wantRejectPlan {
				if err == nil {
					t.Fatalf("expected admission rejection, got nil error")
				}
				if hits.Load() != 0 || decoyHits.Load() != 0 {
					t.Fatalf("unexpected hit on rejected profile (target=%d decoy=%d)", hits.Load(), decoyHits.Load())
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			manager.scribeSelection = plan.scribeSelection
			manager.scribePolicyArgs = plan.scribePolicyArgs

			host := sirius.Host{IP: "127.0.0.1", Ports: []sirius.Port{
				{Number: port, Protocol: "tcp", State: "open", ServiceName: "http"},
				{Number: decoyPort, Protocol: "tcp", State: "open", ServiceName: "http"},
			}}
			reports := inventoryReportTally{}
			manager.forHostPorts("").runScribePhase(ctx, host.IP, host, nil, nil, &reports)

			if msg := badURI.Load(); msg != nil {
				t.Fatal(msg)
			}
			if msg := decoyBadURI.Load(); msg != nil {
				t.Fatal(msg)
			}
			if decoyHits.Load() != 1 {
				t.Fatalf("decoy listener received %d hits, want exactly the default lifecycle request", decoyHits.Load())
			}
			if tc.wantZeroDial {
				if hits.Load() != 0 {
					t.Fatalf("expected 0 hits, got %d", hits.Load())
				}
			} else if hits.Load() != 1 {
				t.Fatalf("expected 1 hit, got %d", hits.Load())
			}

			if len(tc.wantCVEs) == 0 {
				if len(submitted) != 0 {
					t.Fatalf("unexpected submission: %+v", <-submitted)
				}
				return
			}

			if len(submitted) != 1 {
				t.Fatalf("got %d submissions, want 1", len(submitted))
			}
			req := <-submitted
			encoded, err := json.Marshal(req)
			if err != nil {
				t.Fatal(err)
			}
			for _, canary := range []string{
				canaryClusterName, canaryNodeName, canaryClusterUUID,
				canaryCouchUUID, canarySolrHome, canaryGrafanaUser,
				canaryKibanaNode, canaryKibanaUUID,
			} {
				if strings.Contains(string(encoded), canary) {
					t.Fatalf("serialized submission leaked canary %q: %s", canary, encoded)
				}
			}

			wantRecords := len(tc.wantCVEs)
			if tc.wantEOL {
				wantRecords++
			}
			if len(req.Host.Vulnerabilities) != wantRecords {
				t.Fatalf("got %d findings, want %d: %+v", len(req.Host.Vulnerabilities), wantRecords, req.Host.Vulnerabilities)
			}

			wantCVEs := append([]string(nil), tc.wantCVEs...)
			sort.Strings(wantCVEs)
			gotCVEs := make([]string, 0, len(req.Host.Vulnerabilities))

			sawEOL := false
			for _, record := range req.Host.Vulnerabilities {
				if record.VID == "SCRIBE-HTTP-APP-RELEASE-ELASTICSEARCH-EOL" {
					if !tc.wantEOL || sawEOL || record.CVEID != "" {
						t.Fatalf("unexpected lifecycle record: %+v", record)
					}
					sawEOL = true
					continue
				}
				if strings.HasPrefix(record.VID, "CVE-") {
					t.Fatalf("unexpected canonical CVE VID %q; expected SIRIUS-REVIEW-CVE-*", record.VID)
				}
				if !strings.HasPrefix(record.VID, "SIRIUS-REVIEW-CVE-") {
					t.Fatalf("unexpected VID %q", record.VID)
				}
				cve := strings.TrimPrefix(record.VID, "SIRIUS-REVIEW-")
				gotCVEs = append(gotCVEs, cve)

				if record.CVEID != "" {
					t.Errorf("%s: CVEID = %q, want empty", record.VID, record.CVEID)
				}
				if record.RiskScore != 0 {
					t.Errorf("%s: RiskScore = %v, want 0", record.VID, record.RiskScore)
				}
				if record.CVSSScore != 0 {
					t.Errorf("%s: CVSSScore = %v, want 0", record.VID, record.CVSSScore)
				}
				if record.Severity != "informational" {
					t.Errorf("%s: Severity = %q, want informational", record.VID, record.Severity)
				}
				if record.Confidence != 0.3 {
					t.Errorf("%s: Confidence = %v, want 0.3", record.VID, record.Confidence)
				}
				if !reflect.DeepEqual(record.Tags, []string{"scribe", "patch-review"}) {
					t.Errorf("%s: Tags = %#v, want [scribe patch-review]", record.VID, record.Tags)
				}
				if record.Metadata["verdict"] != "unknown" {
					t.Errorf("%s: metadata.verdict = %v, want unknown", record.VID, record.Metadata["verdict"])
				}
				if record.Metadata["review"] != true {
					t.Errorf("%s: metadata.review = %v, want true", record.VID, record.Metadata["review"])
				}
				if record.Metadata["related_cve"] != cve {
					t.Errorf("%s: metadata.related_cve = %v, want %s", record.VID, record.Metadata["related_cve"], cve)
				}
				if record.Metadata["evidence_class"] != "affected_release" {
					t.Errorf("%s: metadata.evidence_class = %v, want affected_release", record.VID, record.Metadata["evidence_class"])
				}
				if record.Metadata["port"] != float64(port) || record.Metadata["protocol"] != "tcp" {
					t.Errorf("%s: unexpected endpoint metadata port=%v protocol=%v", record.VID, record.Metadata["port"], record.Metadata["protocol"])
				}
				dataBytes, err := json.Marshal(record.Metadata["data"])
				if err != nil {
					t.Fatal(err)
				}
				if len(dataBytes) >= 4096 {
					t.Errorf("%s: metadata.data length = %d, want < 4096", record.VID, len(dataBytes))
				}

				wantFM := map[string]any{
					"evidence_class":        "affected_release",
					"review":                true,
					"related_cve":           cve,
					"advisory_id":           cve,
					"product":               tc.product,
					"observed_release":      tc.wantVersion,
					"match_outcome":         "unknown",
					"match_reason":          "prerequisites_unverified",
					"exploitation_verified": false,
					"backport_risk":         false,
				}
				if gotFM := record.Metadata["finding_metadata"]; !reflect.DeepEqual(gotFM, wantFM) {
					t.Errorf("%s: finding_metadata = %#v, want %#v", record.VID, gotFM, wantFM)
				}
			}

			if sawEOL != tc.wantEOL {
				t.Fatalf("lifecycle record present = %v, want %v", sawEOL, tc.wantEOL)
			}
			sort.Strings(gotCVEs)
			if !reflect.DeepEqual(gotCVEs, wantCVEs) {
				t.Fatalf("matched CVEs = %v, want %v", gotCVEs, wantCVEs)
			}
		})
	}

	t.Run("target product version cpe hints neither forge nor suppress findings", func(t *testing.T) {
		nonES := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusNotFound)
		}))
		defer nonES.Close()
		nu, _ := url.Parse(nonES.URL)
		nonESPort, _ := strconv.Atoi(nu.Port())

		recs, summary, err := runner.RunForHost(ctx, scribe.HostFacts{
			IP: "127.0.0.1",
			Ports: []scribe.PortFact{{
				Port:     nonESPort,
				Protocol: "tcp",
				State:    "open",
				Service:  "elasticsearch",
				Product:  "Elasticsearch",
				Version:  "8.18.0",
				CPE:      []string{"cpe:2.3:a:elastic:elasticsearch:8.18.0:*:*:*:*:*:*:*"},
			}},
		}, scribe.Selection{
			IDs: []string{"http-app-release"},
			PolicyArgs: scribe.ProfilePolicyArgs{
				"http-app-release": {
					"endpoint_ip":    json.RawMessage(`"127.0.0.1"`),
					"endpoint_port":  json.RawMessage(strconv.Itoa(nonESPort)),
					"review_product": json.RawMessage(`"elasticsearch"`),
				},
			},
		})
		if err != nil || summary.Failed != 0 || len(summary.Failures) != 0 || summary.Completed != 1 || len(recs) != 0 {
			t.Fatalf("forged target hints manufactured finding or failed: recs=%+v summary=%+v err=%v", recs, summary, err)
		}

		realES := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("X-Elastic-Product", "Elasticsearch")
			_, _ = w.Write([]byte(esBody("8.18.0", "You Know, for Search", false, "default", "tar")))
		}))
		defer realES.Close()
		ru, _ := url.Parse(realES.URL)
		realESPort, _ := strconv.Atoi(ru.Port())

		recs, summary, err = runner.RunForHost(ctx, scribe.HostFacts{
			IP: "127.0.0.1",
			Ports: []scribe.PortFact{{
				Port:     realESPort,
				Protocol: "tcp",
				State:    "open",
				Service:  "kibana",
				Product:  "Kibana",
				Version:  "9.9.9",
				CPE:      []string{"cpe:2.3:a:elastic:kibana:9.9.9:*:*:*:*:*:*:*"},
			}},
		}, scribe.Selection{
			IDs: []string{"http-app-release"},
			PolicyArgs: scribe.ProfilePolicyArgs{
				"http-app-release": {
					"endpoint_ip":    json.RawMessage(`"127.0.0.1"`),
					"endpoint_port":  json.RawMessage(strconv.Itoa(realESPort)),
					"review_product": json.RawMessage(`"elasticsearch"`),
				},
			},
		})
		if err != nil || summary.Failed != 0 || len(summary.Failures) != 0 || summary.Completed != 1 || len(recs) != 1 {
			t.Fatalf("contradictory target hints disrupted live check: recs=%+v summary=%+v err=%v", recs, summary, err)
		}
		if recs[0].VID != "SIRIUS-REVIEW-CVE-2026-78605" {
			t.Fatalf("unexpected VID %q", recs[0].VID)
		}
	})
}

func TestHTTPAppReleaseReviewFailClosed(t *testing.T) {
	ctx := context.Background()
	t.Setenv("SIRIUS_API_KEY", "fixture-key")
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	catalog := scribe.NewCatalog(os.Getenv("HTTP_APP_RELEASE_REPO"), nil)
	if err := catalog.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()

	for _, product := range []string{"elasticsearch", "couchdb", "solr", "grafana", "kibana", "ofbiz"} {
		t.Run(product, func(t *testing.T) {
			var hits atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("X-Elastic-Product", "Elasticsearch")
				_, _ = w.Write([]byte(`{"name":"n1","cluster_name":"c1","version":{"number":"8.18.0","lucene_version":"9.12.0"},"tagline":"You Know, for Search"}`))
			}))
			defer srv.Close()
			u, _ := url.Parse(srv.URL)
			port, _ := strconv.Atoi(u.Port())

			// The unpinned decoy may receive only the default lifecycle GET /.
			var decoyHits atomic.Int32
			var decoyBadURI atomic.Value
			decoy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				decoyHits.Add(1)
				if r.Method != http.MethodGet || r.URL.RequestURI() != "/" {
					decoyBadURI.Store(fmt.Sprintf("decoy got %s %q", r.Method, r.URL.RequestURI()))
				}
				w.WriteHeader(http.StatusOK)
			}))
			defer decoy.Close()
			du, _ := url.Parse(decoy.URL)
			decoyPort, _ := strconv.Atoi(du.Port())

			records, summary, err := runner.RunForHost(ctx, scribe.HostFacts{
				IP: "127.0.0.1",
				Ports: []scribe.PortFact{
					{Port: port, Protocol: "tcp", State: "open", Service: "http"},
				},
			}, scribe.Selection{
				IDs: []string{"http-app-release"},
				PolicyArgs: scribe.ProfilePolicyArgs{
					"http-app-release": {
						"endpoint_ip":    json.RawMessage(`"127.0.0.1"`),
						"endpoint_port":  json.RawMessage(strconv.Itoa(port)),
						"review_product": json.RawMessage(fmt.Sprintf("%q", product)),
					},
				},
			})
			if err != nil || summary.Failed != 0 || len(summary.Failures) != 0 || summary.Completed != 1 || len(records) != 0 {
				t.Fatalf("fail-closed RunForHost mismatch: records=%+v summary=%+v err=%v", records, summary, err)
			}

			kv := &fakeKVStore{data: map[string]string{"scan:http-mw-fc": encodeTestScan(t, activeTestScan("http-mw-fc", 1))}}
			submitted := make(chan SourcedHostRequest, 4)
			api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var request SourcedHostRequest
				if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				submitted <- request
				w.WriteHeader(http.StatusOK)
			}))
			defer api.Close()

			sm := &ScanManager{
				ctx: ctx, currentScanID: "http-mw-fc", apiBaseURL: api.URL, apiHTTPClient: api.Client(),
				scanUpdater: &ScanUpdater{kvStore: kv, keyed: true}, kvStore: kv, logger: &memoryScanLogger{},
				scribe: &scribeRuntime{catalog: catalog, runner: runner},
			}

			var profile Template
			raw := fmt.Appendf(nil, `{
				"id":"http-mw-fc","name":"HTTP application release review fail-closed","type":"custom",
				"enabled_scripts":["scribe:http-app-release"],
				"scan_options":{"scan_types":["vulnerability"]},
				"scribe_policy_args":{"http-app-release":{
					"endpoint_ip":"127.0.0.1","endpoint_port":%d,"review_product":%q}}
			}`, port, product)
			if err := json.Unmarshal(raw, &profile); err != nil {
				t.Fatal(err)
			}
			templates := NewTemplateManager(kv)
			if err := templates.CreateTemplate(ctx, &profile); err != nil {
				t.Fatal(err)
			}
			plan, err := resolveScanPlanWithModules(ctx, ScanOptions{TemplateID: profile.ID}, templates.GetTemplate, sm.scribeResolver(), nil)
			if err != nil {
				t.Fatal(err)
			}
			sm.scribeSelection = plan.scribeSelection
			sm.scribePolicyArgs = plan.scribePolicyArgs

			host := sirius.Host{IP: "127.0.0.1", Ports: []sirius.Port{
				{Number: port, Protocol: "tcp", State: "open", ServiceName: "http"},
				{Number: decoyPort, Protocol: "tcp", State: "open", ServiceName: "http"},
			}}
			reports := inventoryReportTally{}
			sm.forHostPorts("").runScribePhase(ctx, host.IP, host, nil, nil, &reports)
			if len(submitted) != 0 {
				t.Fatalf("expected 0 submissions in fail-closed mode, got %d", len(submitted))
			}
			if reports != (inventoryReportTally{}) {
				t.Fatalf("expected zero inventoryReportTally in fail-closed mode, got %+v", reports)
			}
			if hits.Load() != 0 {
				t.Fatalf("expected 0 pinned-endpoint hits when release module unavailable, got %d", hits.Load())
			}
			if msg := decoyBadURI.Load(); msg != nil || decoyHits.Load() > 1 {
				t.Fatalf("decoy saw more than the default lifecycle request: hits=%d %v", decoyHits.Load(), msg)
			}
		})
	}
}
