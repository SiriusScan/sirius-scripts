package scan

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"slices"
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

// Folded catalog condition: SCRIBE-DIRECTORY-POLICY-LDAP-ANON-SEARCH is emitted
// by module directory-policy with finding id ldap-anon-search
// (check=ldap_anon_search).
const dirAnonSearchVID = "SCRIBE-DIRECTORY-POLICY-LDAP-ANON-SEARCH"

type dirSummaryLogger struct {
	memoryScanLogger
	mu      sync.Mutex
	results []map[string]any
}

func (l *dirSummaryLogger) LogToolExecution(_ string, _ string, _ string, _ time.Duration, _ bool, result map[string]any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.results = append(l.results, result)
}

func (l *dirSummaryLogger) lastScribeResult() map[string]any {
	l.mu.Lock()
	defer l.mu.Unlock()
	for i := len(l.results) - 1; i >= 0; i-- {
		if _, ok := l.results[i]["completed"]; ok {
			return l.results[i]
		}
	}
	return nil
}

func dirEncodeBER(tag byte, val []byte) []byte {
	n := len(val)
	var out []byte
	switch {
	case n < 0x80:
		out = append(out, tag, byte(n))
	case n <= 0xff:
		out = append(out, tag, 0x81, byte(n))
	default:
		out = append(out, tag, 0x82, byte(n>>8), byte(n))
	}
	return append(out, val...)
}

func dirReadBEREnvelope(r io.Reader) (byte, []byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	tag := hdr[0]
	var length int
	if hdr[1]&0x80 == 0 {
		length = int(hdr[1])
	} else {
		numOctets := int(hdr[1] & 0x7f)
		if numOctets == 0 || numOctets > 2 {
			return 0, nil, fmt.Errorf("unsupported BER length octets %d", numOctets)
		}
		lenBuf := make([]byte, numOctets)
		if _, err := io.ReadFull(r, lenBuf); err != nil {
			return 0, nil, err
		}
		for _, b := range lenBuf {
			length = (length << 8) | int(b)
		}
	}
	if length > 8192 {
		return 0, nil, fmt.Errorf("BER payload too large: %d", length)
	}
	body := make([]byte, length)
	if _, err := io.ReadFull(r, body); err != nil {
		return 0, nil, err
	}
	return tag, body, nil
}

func dirTakeBERField(buf *[]byte, expectedTag byte) ([]byte, bool) {
	if len(*buf) < 2 || (*buf)[0] != expectedTag {
		return nil, false
	}
	b := (*buf)[1]
	pos := 2
	var length int
	if b&0x80 == 0 {
		length = int(b)
	} else {
		numOctets := int(b & 0x7f)
		if numOctets == 0 || numOctets > 2 || pos+numOctets > len(*buf) {
			return nil, false
		}
		for i := 0; i < numOctets; i++ {
			length = (length << 8) | int((*buf)[pos+i])
		}
		pos += numOctets
	}
	if pos+length > len(*buf) {
		return nil, false
	}
	val := (*buf)[pos : pos+length]
	*buf = (*buf)[pos+length:]
	return val, true
}

// dirSearchRequest extracts the base DN and the typesOnly flag of an LDAP
// SearchRequest envelope.
func dirSearchRequest(envelope []byte) (baseDN string, typesOnly bool, ok bool) {
	rem := envelope
	if _, ok := dirTakeBERField(&rem, 0x02); !ok {
		return "", false, false
	}
	req, ok := dirTakeBERField(&rem, 0x63)
	if !ok {
		return "", false, false
	}
	dn, ok := dirTakeBERField(&req, 0x04)
	if !ok {
		return "", false, false
	}
	for _, tag := range []byte{0x0a, 0x0a, 0x02, 0x02} { // scope, deref, sizeLimit, timeLimit
		if _, ok := dirTakeBERField(&req, tag); !ok {
			return "", false, false
		}
	}
	flag, ok := dirTakeBERField(&req, 0x01)
	if !ok || len(flag) != 1 {
		return "", false, false
	}
	return string(dn), flag[0] != 0, true
}

type dirLDAPAttr struct {
	name string
	vals []string
}

func dirSearchEntry(dn string, attrs []dirLDAPAttr) []byte {
	var attrSeq []byte
	for _, a := range attrs {
		var vals []byte
		for _, v := range a.vals {
			vals = append(vals, dirEncodeBER(0x04, []byte(v))...)
		}
		var pa []byte
		pa = append(pa, dirEncodeBER(0x04, []byte(a.name))...)
		pa = append(pa, dirEncodeBER(0x31, vals)...)
		attrSeq = append(attrSeq, dirEncodeBER(0x30, pa)...)
	}
	var entry []byte
	entry = append(entry, dirEncodeBER(0x04, []byte(dn))...)
	entry = append(entry, dirEncodeBER(0x30, attrSeq)...)
	var msg []byte
	msg = append(msg, 0x02, 0x01, 0x01)
	msg = append(msg, dirEncodeBER(0x64, entry)...)
	return dirEncodeBER(0x30, msg)
}

func dirSearchDone(code byte, matchedDN, diag string) []byte {
	var done []byte
	done = append(done, 0x0a, 0x01, code)
	done = append(done, dirEncodeBER(0x04, []byte(matchedDN))...)
	done = append(done, dirEncodeBER(0x04, []byte(diag))...)
	var msg []byte
	msg = append(msg, 0x02, 0x01, 0x01)
	msg = append(msg, dirEncodeBER(0x65, done)...)
	return dirEncodeBER(0x30, msg)
}

func dirStartLDAPServer(t *testing.T, handler func(conn net.Conn)) (int, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func(c net.Conn) {
				defer wg.Done()
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				handler(c)
			}(conn)
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	return port, func() {
		_ = ln.Close()
		wg.Wait()
	}
}

// dirDirectResult runs directory-policy through the SDK with every capability
// the scanner registers, exposing the verdict the mapper drops for
// non-vulnerable results.
func dirDirectResult(t *testing.T, catalog *scribe.Catalog, target sdk.Target, args map[string]any) sdk.Result {
	t.Helper()
	mod, ok := catalog.Lookup("directory-policy")
	if !ok {
		t.Fatal("directory-policy not found in catalog")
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

type dirRun struct {
	submitted chan SourcedHostRequest
	logger    *dirSummaryLogger
	planErr   error
}

func dirNewRunner(t *testing.T, ctx context.Context) (*scribe.Catalog, *scribe.Runner) {
	t.Helper()
	t.Setenv("SIRIUS_API_KEY", "fixture-key")
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	catalog := scribe.NewCatalog(os.Getenv("DIRECTORY_POLICY_REPO"), nil)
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

// dirRunProfile saves a profile selecting scribe:directory-policy with the
// given policy arguments JSON, admits it, and runs the Scribe phase.
func dirRunProfile(t *testing.T, ctx context.Context, catalog *scribe.Catalog, runner *scribe.Runner, id, policyArgs string, host sirius.Host) dirRun {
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

	logger := &dirSummaryLogger{}
	manager := &ScanManager{
		ctx: ctx, currentScanID: id, apiBaseURL: api.URL, apiHTTPClient: api.Client(),
		scanUpdater: &ScanUpdater{kvStore: kv, keyed: true}, kvStore: kv, logger: logger,
		scribe: &scribeRuntime{catalog: catalog, runner: runner},
	}
	var profile Template
	raw := fmt.Appendf(nil, `{
		"id":%q,"name":"LDAP directory policy","type":"custom",
		"enabled_scripts":["scribe:directory-policy"],
		"scan_options":{"scan_types":["vulnerability"]},
		"scribe_policy_args":{"directory-policy":%s}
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
		return dirRun{submitted: submitted, logger: logger, planErr: err}
	}
	manager.scribeSelection = plan.scribeSelection
	manager.scribePolicyArgs = plan.scribePolicyArgs
	reports := inventoryReportTally{}
	manager.forHostPorts("").runScribePhase(ctx, host.IP, host, nil, nil, &reports)
	return dirRun{submitted: submitted, logger: logger}
}

// dirAnonPositive answers one search with an entry that (non-compliantly)
// carries attribute values, so the test can prove none of them are retained.
func dirAnonPositive(dnSeen *atomic.Value, typesOnly *atomic.Bool) func(net.Conn) {
	return func(c net.Conn) {
		tag, env, err := dirReadBEREnvelope(c)
		if err != nil || tag != 0x30 {
			return
		}
		if dn, only, ok := dirSearchRequest(env); ok {
			if dnSeen != nil {
				dnSeen.Store(dn)
			}
			if typesOnly != nil {
				typesOnly.Store(only)
			}
		}
		_, _ = c.Write(dirSearchEntry("cn=alice,ou=users,dc=example,dc=com", []dirLDAPAttr{
			{name: "mail", vals: []string{"alice.secret.salary999@example.com"}},
			{name: "employeeNumber", vals: []string{"CONFIDENTIAL-EMP-4242"}},
		}))
		_, _ = c.Write(dirSearchDone(0, "cn=alice,ou=users,dc=example,dc=com", "SENSITIVE-DIAG-MSG"))
	}
}

func dirAnonDenied(code byte) func(net.Conn) {
	return func(c net.Conn) {
		if _, _, err := dirReadBEREnvelope(c); err != nil {
			return
		}
		_, _ = c.Write(dirSearchDone(code, "", "Anonymous bind disallowed"))
	}
}

func dirAnonAttrAbsent(c net.Conn) {
	if _, _, err := dirReadBEREnvelope(c); err != nil {
		return
	}
	_, _ = c.Write(dirSearchEntry("cn=alice,dc=example,dc=com", []dirLDAPAttr{{name: "cn"}}))
	_, _ = c.Write(dirSearchDone(0, "", ""))
}

const dirAnonBaseArgs = `"check":"ldap_anon_search","policy_id":"corp-ldap-acl-v1","vantage_class":"internal","disallow_anonymous_read":true,"base_domain":"example.com","entry_rdn_value":"alice"`

// TestDirectoryPolicyLDAPAnonSearchSavedProfile exercises check=ldap_anon_search
// end to end on a scanner that registers ldap.anon_search, asserting the exact
// catalog VID produced by the mapper and the explicit check selection
// boundaries.
func TestDirectoryPolicyLDAPAnonSearchSavedProfile(t *testing.T) {
	ctx := context.Background()
	catalog, runner := dirNewRunner(t, ctx)

	for _, tc := range []struct {
		name         string
		args         string // policy args after endpoint_ip/endpoint_port
		useTLS       bool
		wrongPort    bool
		handler      func(dnSeen *atomic.Value, typesOnly *atomic.Bool) func(net.Conn)
		finding      bool
		wantAttr     string
		wantVantage  string
		wantBaseDN   string
		wantVerdict  sdk.Verdict // checked through a direct SDK run when set
		wantReason   string
		wantDials    int32
		wantAdmitErr string
	}{
		{
			name:        "positive anonymous read with container_ou",
			args:        dirAnonBaseArgs + `,"container_ou":"users","protected_attribute":"mail"`,
			handler:     dirAnonPositive,
			finding:     true,
			wantAttr:    "mail",
			wantVantage: "internal",
			wantBaseDN:  "cn=alice,ou=users,dc=example,dc=com",
			wantVerdict: sdk.Vulnerable,
			wantDials:   1,
		},
		{
			name:        "positive anonymous read with custom entry_rdn_attr",
			args:        `"check":"ldap_anon_search","policy_id":"corp-ldap-acl-v1","vantage_class":"external","disallow_anonymous_read":true,"base_domain":"corp.example.test","entry_rdn_value":"svc-audit","entry_rdn_attr":"uid","protected_attribute":"employeeNumber"`,
			handler:     dirAnonPositive,
			finding:     true,
			wantAttr:    "employeeNumber",
			wantVantage: "external",
			wantBaseDN:  "uid=svc-audit,dc=corp,dc=example,dc=test",
			wantVerdict: sdk.Vulnerable,
			wantDials:   1,
		},
		{
			name:        "clean insufficientAccessRights",
			args:        dirAnonBaseArgs + `,"container_ou":"users","protected_attribute":"mail"`,
			handler:     func(*atomic.Value, *atomic.Bool) func(net.Conn) { return dirAnonDenied(50) },
			wantVerdict: sdk.NotVulnerable,
			wantDials:   1,
		},
		{
			name:        "clean noSuchObject",
			args:        dirAnonBaseArgs + `,"protected_attribute":"mail"`,
			handler:     func(*atomic.Value, *atomic.Bool) func(net.Conn) { return dirAnonDenied(32) },
			wantVerdict: sdk.NotVulnerable,
			wantDials:   1,
		},
		{
			name:        "clean matched entry without requested attribute",
			args:        dirAnonBaseArgs + `,"protected_attribute":"mail"`,
			handler:     func(*atomic.Value, *atomic.Bool) func(net.Conn) { return dirAnonAttrAbsent },
			wantVerdict: sdk.NotVulnerable,
			wantDials:   1,
		},
		{
			name: "inconclusive non-LDAP reply",
			args: dirAnonBaseArgs + `,"protected_attribute":"mail"`,
			handler: func(*atomic.Value, *atomic.Bool) func(net.Conn) {
				return func(c net.Conn) { _, _ = c.Write([]byte("NOT-LDAP")) }
			},
			wantVerdict: sdk.Unknown,
			wantDials:   1,
		},
		{
			name:        "Root DSE supportedSASLMechanisms rejected before dial",
			args:        dirAnonBaseArgs + `,"protected_attribute":"supportedSASLMechanisms"`,
			handler:     dirAnonPositive,
			wantVerdict: sdk.Unknown,
			wantReason:  "rootdse_attribute_rejected",
		},
		{
			name:        "Root DSE namingContexts mixed case rejected before dial",
			args:        dirAnonBaseArgs + `,"protected_attribute":"NAMINGCONTEXTS"`,
			handler:     dirAnonPositive,
			wantVerdict: sdk.Unknown,
			wantReason:  "rootdse_attribute_rejected",
		},
		{
			name:        "IPv4 literal base_domain rejected before dial",
			args:        `"check":"ldap_anon_search","policy_id":"corp-ldap-acl-v1","vantage_class":"internal","disallow_anonymous_read":true,"base_domain":"127.0.0.1","entry_rdn_value":"alice","protected_attribute":"mail"`,
			handler:     dirAnonPositive,
			wantVerdict: sdk.Unknown,
			wantReason:  "ip_literal_base_domain_rejected",
		},
		{
			name:    "TLS endpoint sends no request",
			args:    dirAnonBaseArgs + `,"protected_attribute":"mail"`,
			useTLS:  true,
			handler: dirAnonPositive,
		},
		{
			name:      "wrong endpoint sends no request",
			args:      dirAnonBaseArgs + `,"protected_attribute":"mail"`,
			wrongPort: true,
			handler:   dirAnonPositive,
		},
		{
			name:    "anonymous read policy off sends no request",
			args:    `"check":"ldap_anon_search","policy_id":"public-dir-v1","vantage_class":"loopback","disallow_anonymous_read":false,"base_domain":"example.com","entry_rdn_value":"alice","protected_attribute":"mail"`,
			handler: dirAnonPositive,
		},
		{
			name:    "ldap_anon_search with plain-sasl-only argument sends no request",
			args:    dirAnonBaseArgs + `,"protected_attribute":"mail","disallow_plain_sasl":true`,
			handler: dirAnonPositive,
		},
		{
			name:    "ldap_plain_sasl with anon-search-only argument sends no request",
			args:    `"check":"ldap_plain_sasl","policy_id":"corp-ldap-acl-v1","disallow_plain_sasl":true,"protected_attribute":"mail"`,
			handler: dirAnonPositive,
		},
		{
			name:    "default check with anon-search-only argument sends no request",
			args:    `"policy_id":"corp-ldap-acl-v1","disallow_plain_sasl":true,"vantage_class":"internal"`,
			handler: dirAnonPositive,
		},
		{
			name:         "unknown check rejected at admission",
			args:         `"check":"ldap_all","policy_id":"corp-ldap-acl-v1","disallow_plain_sasl":true`,
			handler:      dirAnonPositive,
			wantAdmitErr: `invalid value for policy argument "check"`,
		},
		{
			name:         "forged observation rejected at admission",
			args:         dirAnonBaseArgs + `,"protected_attribute":"mail","attribute_present":true`,
			handler:      dirAnonPositive,
			wantAdmitErr: "undeclared policy argument",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var dials atomic.Int32
			var dnSeen atomic.Value
			var typesOnly atomic.Bool
			h := tc.handler(&dnSeen, &typesOnly)
			port, closeServer := dirStartLDAPServer(t, func(conn net.Conn) {
				dials.Add(1)
				h(conn)
			})
			defer closeServer()
			var decoyDials atomic.Int32
			decoyPort, closeDecoy := dirStartLDAPServer(t, func(conn net.Conn) {
				decoyDials.Add(1)
				dirAnonPositive(nil, nil)(conn)
			})
			defer closeDecoy()

			selectedPort := port
			if tc.wrongPort {
				selectedPort = 1
			}
			policyArgs := fmt.Sprintf(`{"endpoint_ip":"127.0.0.1","endpoint_port":%d,%s}`, selectedPort, tc.args)
			serviceName := "ldap"
			if tc.useTLS {
				serviceName = "ssl/ldap"
			}
			host := sirius.Host{IP: "127.0.0.1", Ports: []sirius.Port{
				{Number: port, Protocol: "tcp", State: "open", ServiceName: serviceName},
				{Number: decoyPort, Protocol: "tcp", State: "open", ServiceName: "ldap"},
			}}
			run := dirRunProfile(t, ctx, catalog, runner, "ldap-anon", policyArgs, host)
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
				t.Fatalf("decoy received %d connections", decoyDials.Load())
			}
			if got := dials.Load(); got != tc.wantDials {
				t.Fatalf("connections = %d, want %d", got, tc.wantDials)
			}
			if tc.wantBaseDN != "" {
				if got, _ := dnSeen.Load().(string); got != tc.wantBaseDN {
					t.Fatalf("wire base DN = %q, want %q", got, tc.wantBaseDN)
				}
				if !typesOnly.Load() {
					t.Fatal("search request did not set typesOnly")
				}
			}

			if tc.wantVerdict != "" {
				var direct map[string]any
				if err := json.Unmarshal([]byte(policyArgs), &direct); err != nil {
					t.Fatal(err)
				}
				direct["endpoint_port"] = int64(selectedPort)
				before := dials.Load()
				res := dirDirectResult(t, catalog, sdk.Target{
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
				if tc.wantReason != "" {
					data, _ := res.Output.Data.(map[string]any)
					if data["reason"] != tc.wantReason {
						t.Fatalf("direct reason = %#v, want %q", data["reason"], tc.wantReason)
					}
					if after := dials.Load(); after != before {
						t.Fatalf("pre-dial rejection dialed %d times", after-before)
					}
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
			for _, forbidden := range []string{"alice.secret.salary999", "CONFIDENTIAL-EMP-4242", "SENSITIVE-DIAG-MSG", "dc=example"} {
				if strings.Contains(string(encoded), forbidden) {
					t.Fatalf("submission leaked LDAP value %q: %s", forbidden, encoded)
				}
			}
			if req.Source.Name != "scribe" || req.Host.IP != host.IP ||
				len(req.Host.Ports) != 0 || len(req.Host.Vulnerabilities) != 1 {
				t.Fatalf("unexpected sourced submission: %+v", req)
			}
			v := req.Host.Vulnerabilities[0]
			if v.VID != dirAnonSearchVID || v.Severity != "medium" ||
				v.Metadata["port"] != float64(port) || v.Metadata["protocol"] != "tcp" {
				t.Fatalf("unexpected finding: VID=%q severity=%q metadata=%#v", v.VID, v.Severity, v.Metadata)
			}
			want := map[string]any{
				"condition_id":         dirAnonSearchVID,
				"evidence_class":       "policy",
				"bind_state":           "anonymous",
				"attribute_class":      tc.wantAttr,
				"transport_encrypted":  false,
				"result_code":          float64(0),
				"matched_entry":        true,
				"attribute_present":    true,
				"policy_id":            "corp-ldap-acl-v1",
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

// TestDirectoryPolicyExplicitPlainSASLCheck proves check=ldap_plain_sasl is the
// same check a profile without `check` selects, with the same single Root DSE
// request and VID.
func TestDirectoryPolicyExplicitPlainSASLCheck(t *testing.T) {
	ctx := context.Background()
	catalog, runner := dirNewRunner(t, ctx)

	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	port := listener.Addr().(*net.TCPAddr).Port
	if err := listener.SetDeadline(time.Now().Add(4 * time.Second)); err != nil {
		t.Fatal(err)
	}
	reply := bytes.Join([][]byte{ldapEntry("", "supportedSASLMechanisms", "PLAIN"), ldapDone(1, 0)}, nil)
	served := make(chan error, 1)
	go func() { served <- serveLDAPFixture(listener, reply) }()
	host := sirius.Host{IP: "127.0.0.1", Ports: []sirius.Port{{Number: port, Protocol: "tcp", State: "open", ServiceName: "ldap"}}}
	run := dirRunProfile(t, ctx, catalog, runner, "ldap-plain-explicit", fmt.Sprintf(`{
		"endpoint_ip":"127.0.0.1","endpoint_port":%d,"check":"ldap_plain_sasl",
		"disallow_plain_sasl":true,"policy_id":"directory-cleartext-rules"}`, port), host)
	if run.planErr != nil {
		t.Fatal(run.planErr)
	}
	if err := <-served; err != nil {
		t.Fatal(err)
	}
	assertLDAPListenerIdle(t, listener)
	if len(run.submitted) != 1 {
		t.Fatalf("got %d submissions, want 1", len(run.submitted))
	}
	req := <-run.submitted
	if len(req.Host.Vulnerabilities) != 1 || req.Host.Vulnerabilities[0].VID != "SCRIBE-DIRECTORY-POLICY-LDAP-PLAIN-SASL" {
		t.Fatalf("unexpected vulnerabilities: %+v", req.Host.Vulnerabilities)
	}
}

// TestDirectoryPolicyLDAPAnonSearchFailClosed runs on a scanner without
// ldap.anon_search. The module stays admissible (its ldap_plain_sasl check is
// covered by TestDirectoryPolicySavedProfile on the same scanner), while
// check=ldap_anon_search opens no connection and records nothing: the SDK fails
// the task with a capability denial before any dial.
func TestDirectoryPolicyLDAPAnonSearchFailClosed(t *testing.T) {
	ctx := context.Background()
	catalog, runner := dirNewRunner(t, ctx)
	probe, err := scribe.NewHTTPClient(scribe.HTTPOptions{})
	if err != nil {
		t.Fatal(err)
	}
	_, registered := scribe.Functions(probe)["ldap.anon_search"]
	probe.Close()
	if registered {
		t.Fatal("fail-closed fixture requires a scanner without ldap.anon_search")
	}

	var dials atomic.Int32
	port, closeServer := dirStartLDAPServer(t, func(conn net.Conn) {
		dials.Add(1)
		dirAnonPositive(nil, nil)(conn)
	})
	defer closeServer()
	host := sirius.Host{IP: "127.0.0.1", Ports: []sirius.Port{{Number: port, Protocol: "tcp", State: "open", ServiceName: "ldap"}}}
	run := dirRunProfile(t, ctx, catalog, runner, "ldap-anon-fc",
		fmt.Sprintf(`{"endpoint_ip":"127.0.0.1","endpoint_port":%d,%s,"protected_attribute":"mail"}`, port, dirAnonBaseArgs), host)
	if run.planErr != nil {
		t.Fatalf("directory-policy must stay admissible without ldap.anon_search: %v", run.planErr)
	}
	summary := run.logger.lastScribeResult()
	if summary == nil {
		t.Fatal("expected scribe execution summary")
	}
	if unsupported, _ := summary["unsupported_modules"].([]string); !slices.Contains(unsupported, "directory-policy") {
		t.Fatalf("unsupported_modules = %#v, want directory-policy", unsupported)
	}
	if records, _ := summary["records"].(int); records != 0 {
		t.Fatalf("fail-closed run recorded %d findings", records)
	}
	failures, _ := summary["failures"].([]string)
	if failed, _ := summary["failed"].(int); failed != 1 || len(failures) != 1 ||
		!strings.Contains(failures[0], `capability "ldap.anon_search" denied`) {
		t.Fatalf("unexpected fail-closed summary: %#v", summary)
	}
	if dials.Load() != 0 {
		t.Fatalf("fail-closed run opened %d connections", dials.Load())
	}
	if len(run.submitted) != 0 {
		t.Fatalf("fail-closed run emitted a finding: %+v", <-run.submitted)
	}
}
