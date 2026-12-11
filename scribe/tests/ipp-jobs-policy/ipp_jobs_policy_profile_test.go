package scan

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/SiriusScan/app-scanner/internal/scribe"
	"github.com/SiriusScan/go-api/sirius"
	sdk "github.com/SiriusScan/scribe"
	"github.com/SiriusScan/scribe/runtime/lua54"
)

type ippFixtureLogger struct {
	memoryScanLogger
	mu      sync.Mutex
	results []map[string]any
}

func (l *ippFixtureLogger) LogToolExecution(_ string, _ string, _ string, _ time.Duration, _ bool, result map[string]any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.results = append(l.results, result)
}

func (l *ippFixtureLogger) lastScribeResult() map[string]any {
	l.mu.Lock()
	defer l.mu.Unlock()
	for i := len(l.results) - 1; i >= 0; i-- {
		if _, ok := l.results[i]["completed"]; ok {
			return l.results[i]
		}
	}
	return nil
}

type mockIPPAttr struct {
	tag   byte
	name  string
	value string
}

func appendIPPAttr(dst []byte, valueTag byte, name, value string) []byte {
	dst = append(dst, valueTag)
	dst = binary.BigEndian.AppendUint16(dst, uint16(len(name)))
	dst = append(dst, name...)
	dst = binary.BigEndian.AppendUint16(dst, uint16(len(value)))
	dst = append(dst, value...)
	return dst
}

func buildIPPJobsResponse(status uint16, jobs [][]mockIPPAttr) []byte {
	var out []byte
	out = append(out, 0x01, 0x01)
	out = binary.BigEndian.AppendUint16(out, status)
	out = binary.BigEndian.AppendUint32(out, 1) // request-id
	out = append(out, 0x01)                     // operation-attributes-tag
	out = appendIPPAttr(out, 0x47, "attributes-charset", "utf-8")
	out = appendIPPAttr(out, 0x48, "attributes-natural-language", "en")
	for _, job := range jobs {
		out = append(out, 0x02) // job-attributes-tag
		for _, attr := range job {
			out = appendIPPAttr(out, attr.tag, attr.name, attr.value)
		}
	}
	out = append(out, 0x03) // end-of-attributes-tag
	return out
}

func startMockIPPServer(t *testing.T, useTLS bool, handler http.HandlerFunc) (int, func()) {
	t.Helper()
	var srv *httptest.Server
	if useTLS {
		srv = httptest.NewTLSServer(handler)
	} else {
		srv = httptest.NewServer(handler)
	}
	parsed, err := url.Parse(srv.URL)
	if err != nil {
		srv.Close()
		t.Fatal(err)
	}
	_, portStr, err := net.SplitHostPort(parsed.Host)
	if err != nil {
		srv.Close()
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		srv.Close()
		t.Fatal(err)
	}
	return port, srv.Close
}

func evalIPPDirectVerdict(t *testing.T, catalog *scribe.Catalog, target sdk.Target, args map[string]any) sdk.Result {
	t.Helper()
	mod, ok := catalog.Lookup("ipp-jobs-policy")
	if !ok {
		t.Fatal("ipp-jobs-policy not found in catalog")
	}
	httpClient, err := scribe.NewHTTPClient(scribe.HTTPOptions{Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer httpClient.Close()
	funcs := scribe.Functions(httpClient)
	rt, err := lua54.NewNative(lua54.Options{
		Limits:    lua54.Limits{CPU: 10_000_000, Memory: 32 << 20, Timeout: 10 * time.Second},
		Functions: funcs,
	})
	if err != nil {
		t.Fatal(err)
	}
	eng, err := sdk.New(sdk.Options{Concurrency: 1, HostConcurrency: 1, ScriptTimeout: 10 * time.Second}, rt)
	if err != nil {
		t.Fatal(err)
	}
	grants := make([]string, 0, len(funcs))
	for name := range funcs {
		grants = append(grants, name)
	}
	var got sdk.Result
	err = eng.Run(context.Background(), []sdk.Task{{
		Script:       sdk.Script{ID: mod.ID, Dialect: sdk.Sirius, Source: mod.Source, Args: args},
		Target:       target,
		Capabilities: grants,
	}}, func(r sdk.Result) error {
		got = r
		return nil
	})
	if err != nil {
		t.Fatalf("direct sdk run failed: %v", err)
	}
	return got
}

func TestIPPJobsPolicySavedProfile(t *testing.T) {
	ctx := context.Background()
	t.Setenv("SIRIUS_API_KEY", "fixture-key")
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	catalog := scribe.NewCatalog(os.Getenv("IPP_JOBS_POLICY_REPO"), nil)
	if err := catalog.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()

	exposedPayload := buildIPPJobsResponse(0x0000, [][]mockIPPAttr{
		{
			{tag: 0x21, name: "job-id", value: "\x00\x00\x00\x01"},
			{tag: 0x42, name: "job-name", value: "CONFIDENTIAL-PAYROLL-2026.pdf"},
			{tag: 0x42, name: "job-originating-user-name", value: "alice.secret"},
			{tag: 0x23, name: "job-state", value: "\x00\x00\x00\x05"},
		},
		{
			{tag: 0x21, name: "job-id", value: "\x00\x00\x00\x02"},
			{tag: 0x42, name: "job-name", value: "BOARD-MINUTES.docx"},
			{tag: 0x45, name: "job-uri", value: "ipp://internal-printer.corp/jobs/2"},
		},
	})
	emptyJobsPayload := buildIPPJobsResponse(0x0000, nil)
	deniedForbiddenPayload := buildIPPJobsResponse(0x0401, nil)
	deniedNotAuthPayload := buildIPPJobsResponse(0x0402, nil)
	deniedNotAuthorizedPayload := buildIPPJobsResponse(0x0403, nil)
	serverErrorPayload := buildIPPJobsResponse(0x0500, nil)

	wantCategories := []any{
		"job-id",
		"job-name",
		"job-originating-user-name",
		"job-state",
		"job-uri",
	}

	for _, tc := range []struct {
		name               string
		useTLS             bool
		policyID           string
		vantage            string
		disallowPublicJobs bool
		path               string
		wrongPort          bool
		forged             bool
		httpStatus         int
		responseBody       []byte
		wantVIDs           []string
		wantVerdict        sdk.Verdict
		wantCategories     []any
		wantProto          string
		wantRequestPath    string
		wantMinDials       int32
		wantMaxDials       int32
		checkDirectVerdict bool
	}{
		{
			name:               "positive HTTP IPP exposed jobs with default path",
			policyID:           "corp-print-privacy-v1",
			vantage:            "internal",
			disallowPublicJobs: true,
			httpStatus:         http.StatusOK,
			responseBody:       exposedPayload,
			wantVIDs:           []string{"SCRIBE-IPP-JOBS-POLICY-IPP-JOBS"},
			wantVerdict:        sdk.Vulnerable,
			wantCategories:     wantCategories,
			wantProto:          "ipp",
			wantRequestPath:    "/printers/",
			wantMinDials:       1,
			wantMaxDials:       1,
		},
		{
			name:               "positive HTTPS IPPS exposed jobs with custom path",
			useTLS:             true,
			policyID:           "corp-print-privacy-v1",
			vantage:            "external",
			disallowPublicJobs: true,
			path:               "/printers/exec-laser",
			httpStatus:         http.StatusOK,
			responseBody:       exposedPayload,
			wantVIDs:           []string{"SCRIBE-IPP-JOBS-POLICY-IPP-JOBS"},
			wantVerdict:        sdk.Vulnerable,
			wantCategories:     wantCategories,
			wantProto:          "ipps",
			wantRequestPath:    "/printers/exec-laser",
			wantMinDials:       1,
			wantMaxDials:       1,
		},
		{
			name:               "clean IPP 0x0401 forbidden yields not_vulnerable",
			policyID:           "corp-print-privacy-v1",
			vantage:            "internal",
			disallowPublicJobs: true,
			httpStatus:         http.StatusOK,
			responseBody:       deniedForbiddenPayload,
			wantVerdict:        sdk.NotVulnerable,
			wantMinDials:       1,
			wantMaxDials:       1,
			checkDirectVerdict: true,
		},
		{
			name:               "clean IPP 0x0402 not-authenticated yields not_vulnerable",
			policyID:           "corp-print-privacy-v1",
			vantage:            "internal",
			disallowPublicJobs: true,
			httpStatus:         http.StatusOK,
			responseBody:       deniedNotAuthPayload,
			wantVerdict:        sdk.NotVulnerable,
			wantMinDials:       1,
			wantMaxDials:       1,
			checkDirectVerdict: true,
		},
		{
			name:               "clean IPP 0x0403 not-authorized yields not_vulnerable",
			policyID:           "corp-print-privacy-v1",
			vantage:            "internal",
			disallowPublicJobs: true,
			httpStatus:         http.StatusOK,
			responseBody:       deniedNotAuthorizedPayload,
			wantVerdict:        sdk.NotVulnerable,
			wantMinDials:       1,
			wantMaxDials:       1,
			checkDirectVerdict: true,
		},
		{
			name:               "clean IPP 0x0000 zero jobs yields not_vulnerable",
			policyID:           "corp-print-privacy-v1",
			vantage:            "internal",
			disallowPublicJobs: true,
			httpStatus:         http.StatusOK,
			responseBody:       emptyJobsPayload,
			wantVerdict:        sdk.NotVulnerable,
			wantMinDials:       1,
			wantMaxDials:       1,
			checkDirectVerdict: true,
		},
		{
			name:               "clean disallow_public_jobs=false suppresses finding",
			policyID:           "public-kiosk-policy",
			vantage:            "loopback",
			disallowPublicJobs: false,
			httpStatus:         http.StatusOK,
			responseBody:       exposedPayload,
			wantVerdict:        sdk.NotVulnerable,
			wantMinDials:       1,
			wantMaxDials:       1,
			checkDirectVerdict: true,
		},
		{
			name:               "inconclusive non-IPP HTML page yields unknown",
			policyID:           "corp-print-privacy-v1",
			vantage:            "external",
			disallowPublicJobs: true,
			httpStatus:         http.StatusOK,
			responseBody:       []byte("<html><body>Not an IPP endpoint</body></html>"),
			wantVerdict:        sdk.Unknown,
			wantMinDials:       1,
			wantMaxDials:       1,
			checkDirectVerdict: true,
		},
		{
			name:               "inconclusive HTTP 500 yields unknown",
			policyID:           "corp-print-privacy-v1",
			vantage:            "external",
			disallowPublicJobs: true,
			httpStatus:         http.StatusInternalServerError,
			responseBody:       []byte("internal server error"),
			wantVerdict:        sdk.Unknown,
			wantMinDials:       1,
			wantMaxDials:       1,
			checkDirectVerdict: true,
		},
		{
			name:               "inconclusive IPP 0x0500 server error yields unknown",
			policyID:           "corp-print-privacy-v1",
			vantage:            "external",
			disallowPublicJobs: true,
			httpStatus:         http.StatusOK,
			responseBody:       serverErrorPayload,
			wantVerdict:        sdk.Unknown,
			wantMinDials:       1,
			wantMaxDials:       1,
			checkDirectVerdict: true,
		},
		{
			name:               "wrong endpoint port skipped with zero dials",
			policyID:           "corp-print-privacy-v1",
			vantage:            "internal",
			disallowPublicJobs: true,
			wrongPort:          true,
			httpStatus:         http.StatusOK,
			responseBody:       exposedPayload,
			wantMinDials:       0,
			wantMaxDials:       0,
		},
		{
			name:               "forged undeclared policy arg rejected at admission",
			policyID:           "corp-print-privacy-v1",
			vantage:            "internal",
			disallowPublicJobs: true,
			forged:             true,
			httpStatus:         http.StatusOK,
			responseBody:       exposedPayload,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var dialCount atomic.Int32
			var observedPath atomic.Value
			port, closeServer := startMockIPPServer(t, tc.useTLS, func(w http.ResponseWriter, r *http.Request) {
				dialCount.Add(1)
				observedPath.Store(r.URL.Path)
				w.Header().Set("Content-Type", "application/ipp")
				w.WriteHeader(tc.httpStatus)
				_, _ = w.Write(tc.responseBody)
			})
			defer closeServer()

			var decoyHits atomic.Int32
			decoyPort, closeDecoy := startMockIPPServer(t, false, func(w http.ResponseWriter, r *http.Request) {
				decoyHits.Add(1)
				w.Header().Set("Content-Type", "application/ipp")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(exposedPayload)
			})
			defer closeDecoy()

			kv := &fakeKVStore{data: map[string]string{"scan:ipp-pol": encodeTestScan(t, activeTestScan("ipp-pol", 1))}}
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

			logger := &ippFixtureLogger{}
			manager := &ScanManager{
				ctx: ctx, currentScanID: "ipp-pol", apiBaseURL: api.URL, apiHTTPClient: api.Client(),
				scanUpdater: &ScanUpdater{kvStore: kv, keyed: true}, kvStore: kv, logger: logger,
				scribe: &scribeRuntime{catalog: catalog, runner: runner},
			}

			selectedPort := port
			if tc.wrongPort {
				selectedPort = 1
			}
			extra := fmt.Sprintf(`,"policy_id":%q,"vantage_class":%q,"disallow_public_jobs":%t`, tc.policyID, tc.vantage, tc.disallowPublicJobs)
			if tc.path != "" {
				extra += fmt.Sprintf(`,"path":%q`, tc.path)
			}
			if tc.forged {
				extra += `,"job_count":42`
			}

			var profile Template
			raw := fmt.Appendf(nil, `{
				"id":"ipp-pol","name":"IPP jobs policy","type":"custom",
				"enabled_scripts":["scribe:ipp-jobs-policy"],
				"scan_options":{"scan_types":["vulnerability"]},
				"scribe_policy_args":{"ipp-jobs-policy":{
					"endpoint_ip":"127.0.0.1","endpoint_port":%d%s}}
			}`, selectedPort, extra)
			if err := json.Unmarshal(raw, &profile); err != nil {
				t.Fatal(err)
			}
			templates := NewTemplateManager(kv)
			if err := templates.CreateTemplate(ctx, &profile); err != nil {
				t.Fatal(err)
			}
			plan, err := resolveScanPlanWithModules(ctx, ScanOptions{TemplateID: profile.ID}, templates.GetTemplate, manager.scribeResolver(), nil)
			if tc.forged {
				if err == nil || !strings.Contains(err.Error(), "undeclared policy argument") {
					t.Fatalf("forged policy arg escaped admission: %v", err)
				}
				if dialCount.Load() != 0 {
					t.Fatalf("forged profile dialed target %d times", dialCount.Load())
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			manager.scribeSelection = plan.scribeSelection
			manager.scribePolicyArgs = plan.scribePolicyArgs

			serviceName := "ipp"
			if tc.useTLS {
				serviceName = "ssl/ipp"
			}
			host := sirius.Host{IP: "127.0.0.1", Ports: []sirius.Port{
				{Number: port, Protocol: "tcp", State: "open", ServiceName: serviceName},
				{Number: decoyPort, Protocol: "tcp", State: "open", ServiceName: "ipp"},
			}}
			reports := inventoryReportTally{}
			manager.forHostPorts("").runScribePhase(ctx, host.IP, host, nil, nil, &reports)

			if summary := logger.lastScribeResult(); summary != nil {
				if failed, _ := summary["failed"].(int); failed != 0 {
					t.Fatalf("scribe reported %d failures: %#v", failed, summary)
				}
			}
			if decoyHits.Load() != 0 {
				t.Fatalf("decoy server received %d unexpected hits", decoyHits.Load())
			}
			if got := dialCount.Load(); got < tc.wantMinDials || got > tc.wantMaxDials {
				t.Fatalf("dial count = %d, want [%d..%d]", got, tc.wantMinDials, tc.wantMaxDials)
			}
			if tc.wantRequestPath != "" {
				if gotPath, _ := observedPath.Load().(string); gotPath != tc.wantRequestPath {
					t.Fatalf("request path = %q, want %q", gotPath, tc.wantRequestPath)
				}
			}

			if tc.checkDirectVerdict {
				directArgs := map[string]any{
					"endpoint_ip":          "127.0.0.1",
					"endpoint_port":        int64(selectedPort),
					"policy_id":            tc.policyID,
					"vantage_class":        tc.vantage,
					"disallow_public_jobs": tc.disallowPublicJobs,
				}
				if tc.path != "" {
					directArgs["path"] = tc.path
				}
				res := evalIPPDirectVerdict(t, catalog, sdk.Target{
					Host: "127.0.0.1", IP: "127.0.0.1", Port: uint16(port),
					Protocol: "tcp", State: "open", TLS: tc.useTLS,
				}, directArgs)
				if tc.wantVerdict == sdk.NotVulnerable {
					cleanOK := (res.Status == sdk.Completed && res.Verdict == sdk.NotVulnerable) ||
						(res.Status == sdk.Skipped && strings.Contains(res.Output.SkipReason, "clean verdict"))
					if !cleanOK {
						t.Fatalf("direct clean result = status:%v verdict:%q reason:%q data:%#v, want not_vulnerable",
							res.Status, res.Verdict, res.Output.SkipReason, res.Output.Data)
					}
				} else {
					if res.Status != sdk.Completed {
						t.Fatalf("direct status = %v, want completed (err=%s skip=%q)", res.Status, res.Error, res.Output.SkipReason)
					}
					if res.Verdict != tc.wantVerdict {
						t.Fatalf("direct verdict = %q, want %q (data=%#v)", res.Verdict, tc.wantVerdict, res.Output.Data)
					}
				}
			}

			if len(tc.wantVIDs) == 0 {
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
			if !utf8.Valid(encoded) {
				t.Fatalf("serialized submission is not valid UTF-8")
			}
			// Verify no job names, usernames, or job URIs leaked anywhere.
			encodedStr := string(encoded)
			for _, forbidden := range []string{"CONFIDENTIAL-PAYROLL-2026", "alice.secret", "BOARD-MINUTES", "internal-printer.corp"} {
				if strings.Contains(encodedStr, forbidden) {
					t.Fatalf("submission leaked sensitive IPP job attribute value %q: %s", forbidden, encodedStr)
				}
			}
			if len(req.Host.Vulnerabilities) != 1 {
				t.Fatalf("got %d vulns, want 1: %+v", len(req.Host.Vulnerabilities), req.Host.Vulnerabilities)
			}
			v := req.Host.Vulnerabilities[0]
			if v.VID != "SCRIBE-IPP-JOBS-POLICY-IPP-JOBS" || v.Severity != "medium" {
				t.Fatalf("unexpected VID/severity: %q / %q", v.VID, v.Severity)
			}
			dataBytes, err := json.Marshal(v.Metadata["data"])
			if err != nil {
				t.Fatal(err)
			}
			if len(dataBytes) >= 4096 || !utf8.Valid(dataBytes) {
				t.Fatalf("data size=%d validUTF8=%v", len(dataBytes), utf8.Valid(dataBytes))
			}
			fm, _ := v.Metadata["finding_metadata"].(map[string]any)
			if fm["condition_id"] != "SCRIBE-FILE-SERVICE-POLICY-IPP-JOBS" ||
				fm["protocol"] != tc.wantProto ||
				fm["policy_id"] != tc.policyID ||
				fm["vantage_class"] != tc.vantage ||
				fm["item_count"] != float64(2) ||
				!reflect.DeepEqual(fm["resource_categories"], tc.wantCategories) {
				t.Fatalf("unexpected finding_metadata: %#v", fm)
			}
		})
	}
}

func TestIPPJobsPolicyFailClosed(t *testing.T) {
	ctx := context.Background()
	t.Setenv("SIRIUS_API_KEY", "fixture-key")
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	catalog := scribe.NewCatalog(os.Getenv("IPP_JOBS_POLICY_REPO"), nil)
	if err := catalog.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()

	exposedPayload := buildIPPJobsResponse(0x0000, [][]mockIPPAttr{{
		{tag: 0x21, name: "job-id", value: "\x00\x00\x00\x01"},
		{tag: 0x42, name: "job-name", value: "SECRET.pdf"},
	}})
	var dialCount atomic.Int32
	port, closeServer := startMockIPPServer(t, false, func(w http.ResponseWriter, r *http.Request) {
		dialCount.Add(1)
		w.Header().Set("Content-Type", "application/ipp")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(exposedPayload)
	})
	defer closeServer()

	kv := &fakeKVStore{data: map[string]string{"scan:ipp-fc": encodeTestScan(t, activeTestScan("ipp-fc", 1))}}
	submitted := make(chan SourcedHostRequest, 4)
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request SourcedHostRequest
		if err := json.NewDecoder(r.Body).Decode(&request); err == nil {
			submitted <- request
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer api.Close()

	logger := &ippFixtureLogger{}
	manager := &ScanManager{
		ctx: ctx, currentScanID: "ipp-fc", apiBaseURL: api.URL, apiHTTPClient: api.Client(),
		scanUpdater: &ScanUpdater{kvStore: kv, keyed: true}, kvStore: kv, logger: logger,
		scribe: &scribeRuntime{catalog: catalog, runner: runner},
	}

	var profile Template
	raw := fmt.Appendf(nil, `{
		"id":"ipp-fc","name":"IPP fail closed","type":"custom",
		"enabled_scripts":["scribe:ipp-jobs-policy"],
		"scan_options":{"scan_types":["vulnerability"]},
		"scribe_policy_args":{"ipp-jobs-policy":{
			"endpoint_ip":"127.0.0.1","endpoint_port":%d,
			"policy_id":"corp-print-v1","vantage_class":"internal","disallow_public_jobs":true}}
	}`, port)
	if err := json.Unmarshal(raw, &profile); err != nil {
		t.Fatal(err)
	}
	templates := NewTemplateManager(kv)
	if err := templates.CreateTemplate(ctx, &profile); err != nil {
		t.Fatal(err)
	}
	plan, err := resolveScanPlanWithModules(ctx, ScanOptions{TemplateID: profile.ID}, templates.GetTemplate, manager.scribeResolver(), nil)
	if err != nil {
		t.Fatal(err)
	}
	manager.scribeSelection = plan.scribeSelection
	manager.scribePolicyArgs = plan.scribePolicyArgs

	host := sirius.Host{IP: "127.0.0.1", Ports: []sirius.Port{
		{Number: port, Protocol: "tcp", State: "open", ServiceName: "ipp"},
	}}
	reports := inventoryReportTally{}
	manager.forHostPorts("").runScribePhase(ctx, host.IP, host, nil, nil, &reports)

	summary := logger.lastScribeResult()
	if summary == nil {
		t.Fatal("expected scribe execution summary")
	}
	unsupported, _ := summary["unsupported_modules"].([]string)
	if !slices.Contains(unsupported, "ipp-jobs-policy") {
		t.Fatalf("expected ipp-jobs-policy in unsupported_modules, got %#v", unsupported)
	}
	if records, _ := summary["records"].(int); records != 0 {
		t.Fatalf("fail-closed run recorded %d findings, want 0", records)
	}
	if failed, _ := summary["failed"].(int); failed > 0 {
		failures, _ := summary["failures"].([]string)
		if failed != 1 || len(failures) != 1 || !strings.Contains(failures[0], `capability "net.legacy_probe" denied`) {
			t.Fatalf("unexpected fail-closed failures: %#v", summary)
		}
	}
	if dialCount.Load() != 0 {
		t.Fatalf("fail-closed run dialed target %d times, want 0", dialCount.Load())
	}
	if len(submitted) != 0 {
		t.Fatalf("fail-closed run emitted unexpected finding: %+v", <-submitted)
	}

	// Forged undeclared arg must still be rejected at admission on main checkout.
	var forgedProfile Template
	forgedRaw := fmt.Appendf(nil, `{
		"id":"ipp-fc-forged","name":"IPP forged","type":"custom",
		"enabled_scripts":["scribe:ipp-jobs-policy"],
		"scan_options":{"scan_types":["vulnerability"]},
		"scribe_policy_args":{"ipp-jobs-policy":{
			"endpoint_ip":"127.0.0.1","endpoint_port":%d,
			"policy_id":"corp-print-v1","vantage_class":"internal","disallow_public_jobs":true,"forged_key":true}}
	}`, port)
	if err := json.Unmarshal(forgedRaw, &forgedProfile); err != nil {
		t.Fatal(err)
	}
	if err := templates.CreateTemplate(ctx, &forgedProfile); err != nil {
		t.Fatal(err)
	}
	if _, err := resolveScanPlanWithModules(ctx, ScanOptions{TemplateID: forgedProfile.ID}, templates.GetTemplate, manager.scribeResolver(), nil); err == nil || !strings.Contains(err.Error(), "undeclared policy argument") {
		t.Fatalf("forged policy arg escaped admission: %v", err)
	}
}
