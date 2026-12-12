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

// Folded catalog condition: SCRIBE-FILE-SERVICE-POLICY-IPP-JOBS is emitted by
// module file-service-policy with finding id ipp-jobs (check=ipp_jobs).
const fspIPPJobsVID = "SCRIBE-FILE-SERVICE-POLICY-IPP-JOBS"

type fspSummaryLogger struct {
	memoryScanLogger
	mu      sync.Mutex
	results []map[string]any
}

func (l *fspSummaryLogger) LogToolExecution(_ string, _ string, _ string, _ time.Duration, _ bool, result map[string]any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.results = append(l.results, result)
}

func (l *fspSummaryLogger) lastScribeResult() map[string]any {
	l.mu.Lock()
	defer l.mu.Unlock()
	for i := len(l.results) - 1; i >= 0; i-- {
		if _, ok := l.results[i]["completed"]; ok {
			return l.results[i]
		}
	}
	return nil
}

type fspIPPAttr struct {
	tag   byte
	name  string
	value string
}

func fspAppendIPPAttr(dst []byte, valueTag byte, name, value string) []byte {
	dst = append(dst, valueTag)
	dst = binary.BigEndian.AppendUint16(dst, uint16(len(name)))
	dst = append(dst, name...)
	dst = binary.BigEndian.AppendUint16(dst, uint16(len(value)))
	dst = append(dst, value...)
	return dst
}

func fspIPPJobsResponse(status uint16, jobs [][]fspIPPAttr) []byte {
	var out []byte
	out = append(out, 0x01, 0x01)
	out = binary.BigEndian.AppendUint16(out, status)
	out = binary.BigEndian.AppendUint32(out, 1) // request-id
	out = append(out, 0x01)                     // operation-attributes-tag
	out = fspAppendIPPAttr(out, 0x47, "attributes-charset", "utf-8")
	out = fspAppendIPPAttr(out, 0x48, "attributes-natural-language", "en")
	for _, job := range jobs {
		out = append(out, 0x02) // job-attributes-tag
		for _, attr := range job {
			out = fspAppendIPPAttr(out, attr.tag, attr.name, attr.value)
		}
	}
	out = append(out, 0x03) // end-of-attributes-tag
	return out
}

func fspStartIPPServer(t *testing.T, useTLS bool, handler http.HandlerFunc) (int, func()) {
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

// fspDirectResult runs file-service-policy through the SDK with every
// capability the scanner registers, exposing the verdict the mapper drops for
// non-vulnerable results.
func fspDirectResult(t *testing.T, catalog *scribe.Catalog, target sdk.Target, args map[string]any) sdk.Result {
	t.Helper()
	mod, ok := catalog.Lookup("file-service-policy")
	if !ok {
		t.Fatal("file-service-policy not found in catalog")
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
	_ = eng.Run(context.Background(), []sdk.Task{{
		Script:       sdk.Script{ID: mod.ID, Dialect: sdk.Sirius, Source: mod.Source, Args: args},
		Target:       target,
		Capabilities: grants,
	}}, func(r sdk.Result) error {
		got = r
		return nil
	})
	return got
}

type fspRun struct {
	submitted chan SourcedHostRequest
	logger    *fspSummaryLogger
	planErr   error
}

// fspRunProfile saves a profile selecting scribe:file-service-policy with the
// given policy arguments JSON, admits it, and runs the Scribe phase against the
// supplied host. It returns the captured submissions and execution summary.
func fspRunProfile(t *testing.T, ctx context.Context, catalog *scribe.Catalog, runner *scribe.Runner, id, policyArgs string, host sirius.Host) fspRun {
	t.Helper()
	kv := &fakeKVStore{data: map[string]string{"scan:" + id: encodeTestScan(t, activeTestScan(id, 1))}}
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
	t.Cleanup(api.Close)

	logger := &fspSummaryLogger{}
	manager := &ScanManager{
		ctx: ctx, currentScanID: id, apiBaseURL: api.URL, apiHTTPClient: api.Client(),
		scanUpdater: &ScanUpdater{kvStore: kv, keyed: true}, kvStore: kv, logger: logger,
		scribe: &scribeRuntime{catalog: catalog, runner: runner},
	}
	var profile Template
	raw := fmt.Appendf(nil, `{
		"id":%q,"name":"File service policy","type":"custom",
		"enabled_scripts":["scribe:file-service-policy"],
		"scan_options":{"scan_types":["vulnerability"]},
		"scribe_policy_args":{"file-service-policy":%s}
	}`, id, policyArgs)
	if err := json.Unmarshal(raw, &profile); err != nil {
		t.Fatal(err)
	}
	templates := NewTemplateManager(kv)
	if err := templates.CreateTemplate(ctx, &profile); err != nil {
		t.Fatal(err)
	}
	plan, err := resolveScanPlanWithModules(ctx, ScanOptions{TemplateID: profile.ID}, templates.GetTemplate, manager.scribeResolver(), nil)
	if err != nil {
		return fspRun{submitted: submitted, logger: logger, planErr: err}
	}
	manager.scribeSelection = plan.scribeSelection
	manager.scribePolicyArgs = plan.scribePolicyArgs
	reports := inventoryReportTally{}
	manager.forHostPorts("").runScribePhase(ctx, host.IP, host, nil, nil, &reports)
	return fspRun{submitted: submitted, logger: logger}
}

func fspNewRunner(t *testing.T, ctx context.Context) (*scribe.Catalog, *scribe.Runner) {
	t.Helper()
	t.Setenv("SIRIUS_API_KEY", "fixture-key")
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	catalog := scribe.NewCatalog(os.Getenv("FILE_SERVICE_POLICY_REPO"), nil)
	if err := catalog.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(runner.Close)
	return catalog, runner
}

var fspExposedJobs = fspIPPJobsResponse(0x0000, [][]fspIPPAttr{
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

// TestFileServicePolicyIPPJobsSavedProfile exercises check=ipp_jobs end to end
// on a scanner that registers net.legacy_probe, asserting the exact catalog VID
// produced by the mapper and the explicit check selection boundaries.
func TestFileServicePolicyIPPJobsSavedProfile(t *testing.T) {
	ctx := context.Background()
	catalog, runner := fspNewRunner(t, ctx)

	wantCategories := []any{"job-id", "job-name", "job-originating-user-name", "job-state", "job-uri"}

	for _, tc := range []struct {
		name            string
		useTLS          bool
		args            string // policy args after endpoint_ip/endpoint_port
		wrongPort       bool
		httpStatus      int
		body            []byte
		finding         bool
		wantVerdict     sdk.Verdict // checked through a direct SDK run when set
		wantProto       string
		wantVantage     string
		wantRequestPath string
		wantDials       int32
		wantAdmitErr    string
	}{
		{
			name:            "positive HTTP IPP exposed jobs with default path",
			args:            `"check":"ipp_jobs","policy_id":"corp-print-privacy-v1","vantage_class":"internal","disallow_public_jobs":true`,
			httpStatus:      http.StatusOK,
			body:            fspExposedJobs,
			finding:         true,
			wantVerdict:     sdk.Vulnerable,
			wantProto:       "ipp",
			wantVantage:     "internal",
			wantRequestPath: "/printers/",
			wantDials:       1,
		},
		{
			name:            "positive HTTPS IPPS exposed jobs with custom path",
			useTLS:          true,
			args:            `"check":"ipp_jobs","policy_id":"corp-print-privacy-v1","vantage_class":"external","disallow_public_jobs":true,"ipp_path":"/printers/exec-laser"`,
			httpStatus:      http.StatusOK,
			body:            fspExposedJobs,
			finding:         true,
			wantVerdict:     sdk.Vulnerable,
			wantProto:       "ipps",
			wantVantage:     "external",
			wantRequestPath: "/printers/exec-laser",
			wantDials:       1,
		},
		{
			name:        "clean IPP 0x0401 forbidden",
			args:        `"check":"ipp_jobs","policy_id":"corp-print-privacy-v1","vantage_class":"internal","disallow_public_jobs":true`,
			httpStatus:  http.StatusOK,
			body:        fspIPPJobsResponse(0x0401, nil),
			wantVerdict: sdk.NotVulnerable,
			wantDials:   1,
		},
		{
			name:        "clean IPP 0x0402 not authenticated",
			args:        `"check":"ipp_jobs","policy_id":"corp-print-privacy-v1","vantage_class":"internal","disallow_public_jobs":true`,
			httpStatus:  http.StatusOK,
			body:        fspIPPJobsResponse(0x0402, nil),
			wantVerdict: sdk.NotVulnerable,
			wantDials:   1,
		},
		{
			name:        "clean IPP 0x0403 not authorized",
			args:        `"check":"ipp_jobs","policy_id":"corp-print-privacy-v1","vantage_class":"internal","disallow_public_jobs":true`,
			httpStatus:  http.StatusOK,
			body:        fspIPPJobsResponse(0x0403, nil),
			wantVerdict: sdk.NotVulnerable,
			wantDials:   1,
		},
		{
			name:        "clean IPP successful zero jobs",
			args:        `"check":"ipp_jobs","policy_id":"corp-print-privacy-v1","vantage_class":"internal","disallow_public_jobs":true`,
			httpStatus:  http.StatusOK,
			body:        fspIPPJobsResponse(0x0000, nil),
			wantVerdict: sdk.NotVulnerable,
			wantDials:   1,
		},
		{
			name:        "inconclusive non-IPP HTML page",
			args:        `"check":"ipp_jobs","policy_id":"corp-print-privacy-v1","vantage_class":"external","disallow_public_jobs":true`,
			httpStatus:  http.StatusOK,
			body:        []byte("<html><body>Not an IPP endpoint</body></html>"),
			wantVerdict: sdk.Unknown,
			wantDials:   1,
		},
		{
			name:        "inconclusive HTTP 500",
			args:        `"check":"ipp_jobs","policy_id":"corp-print-privacy-v1","vantage_class":"external","disallow_public_jobs":true`,
			httpStatus:  http.StatusInternalServerError,
			body:        []byte("internal server error"),
			wantVerdict: sdk.Unknown,
			wantDials:   1,
		},
		{
			name:        "inconclusive IPP 0x0500 server error",
			args:        `"check":"ipp_jobs","policy_id":"corp-print-privacy-v1","vantage_class":"external","disallow_public_jobs":true`,
			httpStatus:  http.StatusOK,
			body:        fspIPPJobsResponse(0x0500, nil),
			wantVerdict: sdk.Unknown,
			wantDials:   1,
		},
		{
			name:       "ipp policy off sends no request",
			args:       `"check":"ipp_jobs","policy_id":"public-kiosk-policy","vantage_class":"loopback","disallow_public_jobs":false`,
			httpStatus: http.StatusOK,
			body:       fspExposedJobs,
		},
		{
			name:       "wrong endpoint port sends no request",
			args:       `"check":"ipp_jobs","policy_id":"corp-print-privacy-v1","vantage_class":"internal","disallow_public_jobs":true`,
			wrongPort:  true,
			httpStatus: http.StatusOK,
			body:       fspExposedJobs,
		},
		{
			name:       "ipp_jobs with rsync-only argument sends no request",
			args:       `"check":"ipp_jobs","policy_id":"corp-print-privacy-v1","vantage_class":"internal","disallow_public_jobs":true,"disallow_public_module_list":true`,
			httpStatus: http.StatusOK,
			body:       fspExposedJobs,
		},
		{
			name:       "rsync_modules with ipp-only argument sends no request",
			args:       `"check":"rsync_modules","policy_id":"corp-print-privacy-v1","vantage_class":"internal","disallow_public_module_list":true,"disallow_public_jobs":true`,
			httpStatus: http.StatusOK,
			body:       fspExposedJobs,
		},
		{
			name:         "unknown check rejected at admission",
			args:         `"check":"ipp_all","policy_id":"corp-print-privacy-v1","vantage_class":"internal","disallow_public_jobs":true`,
			wantAdmitErr: `invalid value for policy argument "check"`,
		},
		{
			name:         "forged observation rejected at admission",
			args:         `"check":"ipp_jobs","policy_id":"corp-print-privacy-v1","vantage_class":"internal","disallow_public_jobs":true,"job_count":42`,
			wantAdmitErr: "undeclared policy argument",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var dials atomic.Int32
			var observedPath atomic.Value
			port, closeServer := fspStartIPPServer(t, tc.useTLS, func(w http.ResponseWriter, r *http.Request) {
				dials.Add(1)
				observedPath.Store(r.URL.Path)
				w.Header().Set("Content-Type", "application/ipp")
				w.WriteHeader(tc.httpStatus)
				_, _ = w.Write(tc.body)
			})
			defer closeServer()
			var decoyDials atomic.Int32
			decoyPort, closeDecoy := fspStartIPPServer(t, false, func(w http.ResponseWriter, r *http.Request) {
				decoyDials.Add(1)
				w.Header().Set("Content-Type", "application/ipp")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(fspExposedJobs)
			})
			defer closeDecoy()

			selectedPort := port
			if tc.wrongPort {
				selectedPort = 1
			}
			policyArgs := fmt.Sprintf(`{"endpoint_ip":"127.0.0.1","endpoint_port":%d,%s}`, selectedPort, tc.args)
			serviceName := "ipp"
			if tc.useTLS {
				serviceName = "ssl/ipp"
			}
			host := sirius.Host{IP: "127.0.0.1", Ports: []sirius.Port{
				{Number: port, Protocol: "tcp", State: "open", ServiceName: serviceName},
				{Number: decoyPort, Protocol: "tcp", State: "open", ServiceName: "ipp"},
			}}
			// An "ssl/" service name gives the module a tls=true target (IPPS).
			run := fspRunProfile(t, ctx, catalog, runner, "ipp-pol", policyArgs, host)
			if tc.wantAdmitErr != "" {
				if run.planErr == nil || !strings.Contains(run.planErr.Error(), tc.wantAdmitErr) {
					t.Fatalf("admission error = %v, want %q", run.planErr, tc.wantAdmitErr)
				}
				if dials.Load() != 0 {
					t.Fatalf("rejected profile dialed target %d times", dials.Load())
				}
				return
			}
			if run.planErr != nil {
				t.Fatal(run.planErr)
			}
			if summary := run.logger.lastScribeResult(); summary != nil {
				if failed, _ := summary["failed"].(int); failed != 0 {
					t.Fatalf("scribe reported %d failures: %#v", failed, summary)
				}
			}
			if decoyDials.Load() != 0 {
				t.Fatalf("decoy received %d requests", decoyDials.Load())
			}
			if got := dials.Load(); got != tc.wantDials {
				t.Fatalf("requests = %d, want %d", got, tc.wantDials)
			}
			if tc.wantRequestPath != "" {
				if got, _ := observedPath.Load().(string); got != tc.wantRequestPath {
					t.Fatalf("request path = %q, want %q", got, tc.wantRequestPath)
				}
			}

			if tc.wantVerdict != "" {
				var direct map[string]any
				if err := json.Unmarshal([]byte(policyArgs), &direct); err != nil {
					t.Fatal(err)
				}
				direct["endpoint_port"] = int64(selectedPort)
				res := fspDirectResult(t, catalog, sdk.Target{
					Host: "127.0.0.1", IP: "127.0.0.1", Port: uint16(port),
					Protocol: "tcp", State: "open", TLS: tc.useTLS,
				}, direct)
				if tc.wantVerdict == sdk.NotVulnerable {
					clean := (res.Status == sdk.Completed && res.Verdict == sdk.NotVulnerable) ||
						(res.Status == sdk.Skipped && strings.Contains(res.Output.SkipReason, "clean verdict"))
					if !clean {
						t.Fatalf("direct result = status:%v verdict:%q reason:%q data:%#v, want not_vulnerable",
							res.Status, res.Verdict, res.Output.SkipReason, res.Output.Data)
					}
				} else if res.Status != sdk.Completed || res.Verdict != tc.wantVerdict {
					t.Fatalf("direct result = status:%v verdict:%q err:%s data:%#v, want %q",
						res.Status, res.Verdict, res.Error, res.Output.Data, tc.wantVerdict)
				}
			}

			if !tc.finding {
				if len(run.submitted) != 0 {
					t.Fatalf("unexpected submission: %+v", <-run.submitted)
				}
				return
			}
			if len(run.submitted) != 1 {
				t.Fatalf("got %d submissions, want 1", len(run.submitted))
			}
			req := <-run.submitted
			encoded, err := json.Marshal(req)
			if err != nil {
				t.Fatal(err)
			}
			if !utf8.Valid(encoded) {
				t.Fatal("serialized submission is not valid UTF-8")
			}
			for _, forbidden := range []string{"CONFIDENTIAL-PAYROLL-2026", "alice.secret", "BOARD-MINUTES", "internal-printer.corp"} {
				if strings.Contains(string(encoded), forbidden) {
					t.Fatalf("submission leaked IPP job attribute value %q: %s", forbidden, encoded)
				}
			}
			if req.Source.Name != "scribe" || req.Host.IP != host.IP ||
				len(req.Host.Ports) != 0 || len(req.Host.Vulnerabilities) != 1 {
				t.Fatalf("unexpected sourced submission: %+v", req)
			}
			v := req.Host.Vulnerabilities[0]
			if v.VID != fspIPPJobsVID || v.Severity != "medium" ||
				v.Metadata["port"] != float64(port) || v.Metadata["protocol"] != "tcp" {
				t.Fatalf("unexpected finding: VID=%q severity=%q metadata=%#v", v.VID, v.Severity, v.Metadata)
			}
			want := map[string]any{
				"condition_id":         fspIPPJobsVID,
				"evidence_class":       "policy",
				"protocol":             tc.wantProto,
				"resource_class":       "print-job",
				"resource_categories":  wantCategories,
				"visibility_scope":     "unauthenticated",
				"item_count":           float64(2),
				"status_code":          float64(0),
				"policy_id":            "corp-print-privacy-v1",
				"vantage_class":        tc.wantVantage,
				"policy_match":         true,
				"observation_complete": true,
			}
			if got := v.Metadata["finding_metadata"]; !reflect.DeepEqual(got, want) {
				t.Fatalf("finding_metadata = %#v, want %#v", got, want)
			}
		})
	}
}

// TestFileServicePolicyExplicitRsyncCheck proves check=rsync_modules is the
// same check a profile without `check` selects, with the same VID.
func TestFileServicePolicyExplicitRsyncCheck(t *testing.T) {
	ctx := context.Background()
	catalog, runner := fspNewRunner(t, ctx)

	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	port := listener.Addr().(*net.TCPAddr).Port
	if err := listener.SetDeadline(time.Now().Add(4 * time.Second)); err != nil {
		t.Fatal(err)
	}
	served := make(chan error, 1)
	go func() {
		served <- serveRsyncFixture(listener, "@RSYNCD: 31.0\n", "secret-backup-canary\tcomment\n@RSYNCD: EXIT\n", false)
	}()
	host := sirius.Host{IP: "127.0.0.1", Ports: []sirius.Port{{Number: port, Protocol: "tcp", State: "open", ServiceName: "rsync"}}}
	run := fspRunProfile(t, ctx, catalog, runner, "rsync-explicit", fmt.Sprintf(`{
		"endpoint_ip":"127.0.0.1","endpoint_port":%d,"check":"rsync_modules",
		"policy_id":"rsync-module-confidentiality","vantage_class":"internal",
		"disallow_public_module_list":true}`, port), host)
	if run.planErr != nil {
		t.Fatal(run.planErr)
	}
	if err := <-served; err != nil {
		t.Fatal(err)
	}
	assertRsyncListenerIdle(t, listener)
	if len(run.submitted) != 1 {
		t.Fatalf("got %d submissions, want 1", len(run.submitted))
	}
	req := <-run.submitted
	if len(req.Host.Vulnerabilities) != 1 || req.Host.Vulnerabilities[0].VID != "SCRIBE-FILE-SERVICE-POLICY-RSYNC-MODULES" {
		t.Fatalf("unexpected vulnerabilities: %+v", req.Host.Vulnerabilities)
	}
}

// TestFileServicePolicyIPPJobsFailClosed runs on a scanner without
// net.legacy_probe. The module stays admissible (its rsync check is covered by
// TestFileServicePolicySavedProfile on the same scanner), while check=ipp_jobs
// sends no request and records nothing: the SDK fails the task with a
// capability denial before any dial.
func TestFileServicePolicyIPPJobsFailClosed(t *testing.T) {
	ctx := context.Background()
	catalog, runner := fspNewRunner(t, ctx)
	probe, err := scribe.NewHTTPClient(scribe.HTTPOptions{})
	if err != nil {
		t.Fatal(err)
	}
	_, registered := scribe.Functions(probe)["net.legacy_probe"]
	probe.Close()
	if registered {
		t.Fatal("fail-closed fixture requires a scanner without net.legacy_probe")
	}

	var dials atomic.Int32
	port, closeServer := fspStartIPPServer(t, false, func(w http.ResponseWriter, r *http.Request) {
		dials.Add(1)
		w.Header().Set("Content-Type", "application/ipp")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(fspExposedJobs)
	})
	defer closeServer()
	host := sirius.Host{IP: "127.0.0.1", Ports: []sirius.Port{{Number: port, Protocol: "tcp", State: "open", ServiceName: "ipp"}}}
	run := fspRunProfile(t, ctx, catalog, runner, "ipp-fc", fmt.Sprintf(`{
		"endpoint_ip":"127.0.0.1","endpoint_port":%d,"check":"ipp_jobs",
		"policy_id":"corp-print-v1","vantage_class":"internal","disallow_public_jobs":true}`, port), host)
	if run.planErr != nil {
		t.Fatalf("file-service-policy must stay admissible without net.legacy_probe: %v", run.planErr)
	}
	summary := run.logger.lastScribeResult()
	if summary == nil {
		t.Fatal("expected scribe execution summary")
	}
	if unsupported, _ := summary["unsupported_modules"].([]string); !slices.Contains(unsupported, "file-service-policy") {
		t.Fatalf("unsupported_modules = %#v, want file-service-policy", unsupported)
	}
	if records, _ := summary["records"].(int); records != 0 {
		t.Fatalf("fail-closed run recorded %d findings", records)
	}
	failures, _ := summary["failures"].([]string)
	if failed, _ := summary["failed"].(int); failed != 1 || len(failures) != 1 ||
		!strings.Contains(failures[0], `capability "net.legacy_probe" denied`) {
		t.Fatalf("unexpected fail-closed summary: %#v", summary)
	}
	if dials.Load() != 0 {
		t.Fatalf("fail-closed run sent %d requests", dials.Load())
	}
	if len(run.submitted) != 0 {
		t.Fatalf("fail-closed run emitted a finding: %+v", <-run.submitted)
	}
}
