package scan

// Saved-profile coverage for the opt-in SMBv1 check folded into smb-negotiate
// (check_smb1 -> SCRIBE-SMB-NEGOTIATE-SMB1 via smb.negotiate_v1). It is
// overlaid next to smb_profile_policy_test.go and reuses its SMB2 frame
// builders and submission types.

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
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
)

const smb1ConditionVID = "SCRIBE-SMB-NEGOTIATE-SMB1"

func smb1NetBIOSFrame(payload []byte) []byte {
	frame := make([]byte, 4+len(payload))
	binary.BigEndian.PutUint32(frame[0:4], uint32(len(payload)))
	copy(frame[4:], payload)
	return frame
}

// smb1NegotiateReply builds an SMBv1 COM_NEGOTIATE reply.
func smb1NegotiateReply(status uint32, wordCount byte, dialectIndex uint16) []byte {
	smb := make([]byte, 32+1+int(wordCount)*2+2)
	copy(smb[0:4], []byte{0xff, 'S', 'M', 'B'})
	smb[4] = 0x72
	binary.LittleEndian.PutUint32(smb[5:9], status)
	smb[9] = 0x98
	binary.LittleEndian.PutUint16(smb[10:12], 0xC801)
	smb[32] = wordCount
	if wordCount >= 1 {
		binary.LittleEndian.PutUint16(smb[33:35], dialectIndex)
	}
	return smb1NetBIOSFrame(smb)
}

// smbDualResponder answers SMBv1 and SMB2/3 negotiate requests on one port,
// one request per connection, and counts each kind separately.
type smbDualResponder struct {
	port       int
	smb1Hits   atomic.Int64
	smb2Hits   atomic.Int64
	otherHits  atomic.Int64
	badSMB1    atomic.Int64
	extraBytes atomic.Int64
	conns      sync.WaitGroup
}

func (r *smbDualResponder) total() int64 {
	return r.smb1Hits.Load() + r.smb2Hits.Load() + r.otherHits.Load()
}

func (r *smbDualResponder) settle() {
	r.conns.Wait()
}

func startSMBDualResponder(t *testing.T, smb1Reply, smb2Reply []byte) *smbDualResponder {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := &smbDualResponder{port: ln.Addr().(*net.TCPAddr).Port}
	var accept sync.WaitGroup
	accept.Add(1)
	go func() {
		defer accept.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			r.conns.Add(1)
			go func(c net.Conn) {
				defer r.conns.Done()
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(3 * time.Second))
				var hdr [4]byte
				if _, err := io.ReadFull(c, hdr[:]); err != nil {
					r.otherHits.Add(1)
					return
				}
				length := int(hdr[1])<<16 | int(hdr[2])<<8 | int(hdr[3])
				if hdr[0] != 0 || length < 4 || length > 8192 {
					r.otherHits.Add(1)
					_, _ = io.WriteString(c, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
					return
				}
				payload := make([]byte, length)
				if _, err := io.ReadFull(c, payload); err != nil {
					r.otherHits.Add(1)
					return
				}
				switch {
				case bytes.Equal(payload[:4], []byte{0xff, 'S', 'M', 'B'}):
					r.smb1Hits.Add(1)
					if payload[4] != 0x72 || !bytes.HasSuffix(payload, []byte("\x02NT LM 0.12\x00")) {
						r.badSMB1.Add(1)
					}
					_, _ = c.Write(smb1Reply)
				case bytes.Equal(payload[:4], []byte{0xfe, 'S', 'M', 'B'}):
					r.smb2Hits.Add(1)
					_, _ = c.Write(smb2Reply)
				default:
					r.otherHits.Add(1)
				}
				tail, _ := io.ReadAll(c)
				r.extraBytes.Add(int64(len(tail)))
			}(conn)
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		accept.Wait()
		r.conns.Wait()
	})
	return r
}

type smbSummaryLogger struct {
	memoryScanLogger
	mu      sync.Mutex
	summary map[string]any
}

func (l *smbSummaryLogger) LogToolExecution(_ string, _ string, _ string, _ time.Duration, _ bool, result map[string]any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, ok := result["completed"]; ok {
		l.summary = result
	}
}

func (l *smbSummaryLogger) last() map[string]any {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.summary
}

type smbProfileRun struct {
	submissions []submittedHostRequest
	summary     map[string]any
}

// runSMBProfile admits a saved profile, runs the Scribe phase against the
// given ports, and returns the serialized POST /host/with-source bodies and
// the phase summary.
func runSMBProfile(t *testing.T, resolver *scribeRuntime, profileJSON string, ports []sirius.Port) smbProfileRun {
	t.Helper()
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	t.Setenv("SIRIUS_API_KEY", "test-smb-key")

	var mu sync.Mutex
	var submissions []submittedHostRequest
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/host/with-source" {
			t.Errorf("unexpected API call: %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read submission body: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if !utf8.Valid(body) {
			t.Errorf("submission body is not valid UTF-8")
		}
		var req submittedHostRequest
		if err := json.Unmarshal(body, &req); err != nil {
			t.Errorf("unmarshal submission JSON: %v (body=%s)", err, string(body))
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		mu.Lock()
		submissions = append(submissions, req)
		mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}))
	defer api.Close()

	var profile Template
	if err := json.Unmarshal([]byte(profileJSON), &profile); err != nil {
		t.Fatal(err)
	}
	plan := admit(t, profile, resolver)

	ctx := context.Background()
	logger := &smbSummaryLogger{}
	sm := &ScanManager{
		ctx:           ctx,
		apiBaseURL:    api.URL,
		apiHTTPClient: api.Client(),
		logger:        logger,
		scribe:        resolver,
	}
	sm.scribeSelection = plan.scribeSelection
	sm.scribePolicyArgs = plan.scribePolicyArgs
	var tally inventoryReportTally
	sm.runScribePhase(ctx, "127.0.0.1", sirius.Host{IP: "127.0.0.1", Hostname: "smb.local", Ports: ports}, nil, nil, &tally)

	mu.Lock()
	defer mu.Unlock()
	return smbProfileRun{submissions: append([]submittedHostRequest(nil), submissions...), summary: logger.last()}
}

func smbTestResolver(t *testing.T) *scribeRuntime {
	t.Helper()
	root := os.Getenv("SMB_CATALOG_REPO")
	if root == "" {
		t.Fatal("SMB_CATALOG_REPO is required")
	}
	catalog := scribe.NewCatalog(root, nil)
	if err := catalog.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(runner.Close)
	return &scribeRuntime{catalog: catalog, runner: runner}
}

func smbPort(port int, service string) sirius.Port {
	return sirius.Port{Number: port, Protocol: "tcp", State: "open", ServiceName: service}
}

func summaryInt(t *testing.T, summary map[string]any, key string) int {
	t.Helper()
	if summary == nil {
		t.Fatalf("missing Scribe phase summary")
	}
	value, ok := summary[key].(int)
	if !ok {
		t.Fatalf("summary[%q] = %#v", key, summary[key])
	}
	return value
}

type vidAtPort struct {
	port int
	vid  string
}

func vulnsByPort(t *testing.T, run smbProfileRun) map[vidAtPort]submittedVuln {
	t.Helper()
	out := map[vidAtPort]submittedVuln{}
	for _, sub := range run.submissions {
		if sub.Source.Name != "scribe" || sub.Host.IP != "127.0.0.1" {
			t.Fatalf("unexpected submission source/host: %+v", sub)
		}
		for _, v := range sub.Host.Vulnerabilities {
			port, ok := v.Metadata["port"].(float64)
			if !ok {
				t.Fatalf("missing numeric port: %#v", v.Metadata)
			}
			key := vidAtPort{port: int(port), vid: v.VID}
			if _, dup := out[key]; dup {
				t.Fatalf("duplicate %s on port %d", v.VID, key.port)
			}
			out[key] = v
		}
	}
	return out
}

func assertSMB1Finding(t *testing.T, v submittedVuln) {
	t.Helper()
	if v.Title != "SMBv1 enabled" || v.Severity != "high" || v.Confidence != 0.9 {
		t.Fatalf("unexpected SMB1 record: %+v", v)
	}
	if v.VID != smb1ConditionVID || v.Metadata["module_id"] != "smb-negotiate" {
		t.Fatalf("SMB1 record attributed to %v", v.Metadata["module_id"])
	}
	if v.Metadata["protocol"] != "tcp" || v.Metadata["verdict"] != "vulnerable" {
		t.Fatalf("unexpected SMB1 endpoint/verdict metadata: %#v", v.Metadata)
	}
	fm, _ := v.Metadata["finding_metadata"].(map[string]any)
	if fm["evidence_class"] != "observed" || fm["dialect"] != "NT LM 0.12" || fm["dialect_index"] != float64(0) ||
		fm["smb1_accepted"] != true || fm["smb2_only"] != false || fm["observation_complete"] != true ||
		fm["negotiation_scope"] != "pre_session_smb1" {
		t.Fatalf("unexpected SMB1 finding_metadata: %#v", fm)
	}
}

func TestRegisteredSMBNegotiateSMB1SavedProfile(t *testing.T) {
	resolver := smbTestResolver(t)
	mod, ok := resolver.catalog.Lookup("smb-negotiate")
	if !ok {
		t.Fatal("smb-negotiate not in catalog")
	}
	if !slices.Equal(mod.Capabilities, []string{"smb.negotiate", "smb.negotiate_v1"}) {
		t.Fatalf("capabilities = %v", mod.Capabilities)
	}
	if _, ok := resolver.catalog.Lookup("smb1-negotiate"); ok {
		t.Fatal("dissolved smb1-negotiate module is still registered")
	}

	smb21SigningOptional := buildSMBProfileFrame(0x0210, 0x0001, 0)
	smb311SigningRequired := buildSMBProfileFrame(0x0311, 0x0003, 0, smb311PreauthCtx(), smb311EncCtx(0x0004))
	smb1Accepted := smb1NegotiateReply(0, 17, 0)
	httpBanner := []byte("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")

	t.Run("check_smb1 with signing policy across reply shapes", func(t *testing.T) {
		both := startSMBDualResponder(t, smb1Accepted, smb21SigningOptional)
		smb1Only := startSMBDualResponder(t, smb1Accepted, smb1Accepted)
		smb2Only := startSMBDualResponder(t, buildSMBProfileFrame(0x0311, 0x0003, 0), smb311SigningRequired)
		rejected := startSMBDualResponder(t, smb1NegotiateReply(0, 1, 0xFFFF), smb311SigningRequired)
		notSupported := startSMBDualResponder(t, smb1NegotiateReply(0xC00000BB, 0, 0), smb311SigningRequired)
		nonSMB := startSMBDualResponder(t, httpBanner, httpBanner)

		run := runSMBProfile(t, resolver, `{
			"id": "smb1-and-signing",
			"enabled_scripts": ["scribe:smb-negotiate"],
			"scribe_policy_args": {"smb-negotiate": {
				"check_smb1": true,
				"require_signing": true,
				"policy_id": "corp-smb-signing-v1",
				"vantage_class": "internal"
			}}
		}`, []sirius.Port{
			smbPort(both.port, "microsoft-ds"),
			// False labels cannot suppress the live SMBv1 result.
			smbPort(smb1Only.port, "http"),
			smbPort(smb2Only.port, "microsoft-ds"),
			smbPort(rejected.port, "microsoft-ds"),
			smbPort(notSupported.port, "microsoft-ds"),
			smbPort(nonSMB.port, "unknown"),
		})
		for _, r := range []*smbDualResponder{both, smb1Only, smb2Only, rejected, notSupported, nonSMB} {
			r.settle()
		}

		if summaryInt(t, run.summary, "completed") != 6 || summaryInt(t, run.summary, "failed") != 0 ||
			summaryInt(t, run.summary, "records") != 3 {
			t.Fatalf("unexpected summary: %#v", run.summary)
		}
		if unsupported, _ := run.summary["unsupported_modules"].([]string); len(unsupported) != 0 {
			t.Fatalf("unsupported_modules = %v on a runtime with both capabilities", unsupported)
		}
		for name, r := range map[string]*smbDualResponder{"both": both, "smb1Only": smb1Only, "smb2Only": smb2Only, "rejected": rejected, "notSupported": notSupported} {
			if r.smb1Hits.Load() != 1 || r.smb2Hits.Load() != 1 || r.otherHits.Load() != 0 || r.badSMB1.Load() != 0 || r.extraBytes.Load() != 0 {
				t.Fatalf("%s hits smb1=%d smb2=%d other=%d bad=%d extra=%d", name,
					r.smb1Hits.Load(), r.smb2Hits.Load(), r.otherHits.Load(), r.badSMB1.Load(), r.extraBytes.Load())
			}
		}
		if nonSMB.total() != 2 {
			t.Fatalf("non-SMB endpoint received %d connections, want 2", nonSMB.total())
		}

		got := vulnsByPort(t, run)
		if len(got) != 3 {
			t.Fatalf("got %d records, want 3: %+v", len(got), got)
		}
		assertSMB1Finding(t, got[vidAtPort{both.port, smb1ConditionVID}])
		assertSMB1Finding(t, got[vidAtPort{smb1Only.port, smb1ConditionVID}])
		signing, ok := got[vidAtPort{both.port, "SCRIBE-SMB-NEGOTIATE-SIGNING-OPTIONAL"}]
		if !ok {
			t.Fatalf("missing SIGNING-OPTIONAL beside SMB1 on port %d", both.port)
		}
		fm := signing.Metadata["finding_metadata"].(map[string]any)
		limits := stringSlice(t, fm["dialect_limits"])
		if fm["policy_id"] != "corp-smb-signing-v1" || !slices.Contains(limits, "smb1_probed_separately") || slices.Contains(limits, "smb1_not_probed") {
			t.Fatalf("unexpected signing metadata with check_smb1: %#v", fm)
		}
	})

	t.Run("check_smb1 alone reports only SMBv1", func(t *testing.T) {
		both := startSMBDualResponder(t, smb1Accepted, smb21SigningOptional)
		smb2Only := startSMBDualResponder(t, buildSMBProfileFrame(0x0311, 0x0001, 0), smb21SigningOptional)
		run := runSMBProfile(t, resolver, `{
			"id": "smb1-only",
			"enabled_scripts": ["scribe:smb-negotiate"],
			"scribe_policy_args": {"smb-negotiate": {"check_smb1": true}}
		}`, []sirius.Port{smbPort(both.port, "microsoft-ds"), smbPort(smb2Only.port, "microsoft-ds")})
		both.settle()
		smb2Only.settle()
		got := vulnsByPort(t, run)
		if len(got) != 1 {
			t.Fatalf("got %d records, want 1: %+v", len(got), got)
		}
		assertSMB1Finding(t, got[vidAtPort{both.port, smb1ConditionVID}])
		if smb2Only.smb1Hits.Load() != 1 || smb2Only.smb2Hits.Load() != 1 {
			t.Fatalf("smb2Only hits smb1=%d smb2=%d", smb2Only.smb1Hits.Load(), smb2Only.smb2Hits.Load())
		}
	})

	t.Run("default profile keeps one SMB2 request and no SMBv1 probe", func(t *testing.T) {
		both := startSMBDualResponder(t, smb1Accepted, smb21SigningOptional)
		run := runSMBProfile(t, resolver, `{
			"id": "signing-default",
			"enabled_scripts": ["scribe:smb-negotiate"],
			"scribe_policy_args": {"smb-negotiate": {
				"require_signing": true,
				"policy_id": "corp-smb-signing-v1",
				"vantage_class": "internal"
			}}
		}`, []sirius.Port{smbPort(both.port, "microsoft-ds")})
		both.settle()
		if both.smb1Hits.Load() != 0 || both.smb2Hits.Load() != 1 {
			t.Fatalf("default profile hits smb1=%d smb2=%d, want 0/1", both.smb1Hits.Load(), both.smb2Hits.Load())
		}
		got := vulnsByPort(t, run)
		if len(got) != 1 {
			t.Fatalf("got %d records, want 1: %+v", len(got), got)
		}
		signing, ok := got[vidAtPort{both.port, "SCRIBE-SMB-NEGOTIATE-SIGNING-OPTIONAL"}]
		if !ok {
			t.Fatalf("missing SIGNING-OPTIONAL: %+v", got)
		}
		limits := stringSlice(t, signing.Metadata["finding_metadata"].(map[string]any)["dialect_limits"])
		if !slices.Contains(limits, "smb1_not_probed") {
			t.Fatalf("default dialect_limits changed: %v", limits)
		}
	})

	t.Run("endpoint scope limits both exchanges", func(t *testing.T) {
		selected := startSMBDualResponder(t, smb1Accepted, smb21SigningOptional)
		decoy := startSMBDualResponder(t, smb1Accepted, smb21SigningOptional)
		run := runSMBProfile(t, resolver, `{
			"id": "smb1-scoped",
			"enabled_scripts": ["scribe:smb-negotiate"],
			"scribe_policy_args": {"smb-negotiate": {
				"check_smb1": true,
				"endpoint_ip": "127.0.0.1",
				"endpoint_port": `+strconv.Itoa(selected.port)+`
			}}
		}`, []sirius.Port{smbPort(selected.port, "microsoft-ds"), smbPort(decoy.port, "microsoft-ds")})
		selected.settle()
		decoy.settle()
		if decoy.total() != 0 {
			t.Fatalf("decoy received %d connections", decoy.total())
		}
		got := vulnsByPort(t, run)
		if len(got) != 1 {
			t.Fatalf("got %d records, want 1: %+v", len(got), got)
		}
		assertSMB1Finding(t, got[vidAtPort{selected.port, smb1ConditionVID}])
	})

	t.Run("non-boolean check_smb1 is rejected at admission", func(t *testing.T) {
		var forged Template
		if err := json.Unmarshal([]byte(`{
			"id": "forged-smb1",
			"enabled_scripts": ["scribe:smb-negotiate"],
			"scan_options": {"scan_types": ["vulnerability"]},
			"scribe_policy_args": {"smb-negotiate": {"check_smb1": "true"}}
		}`), &forged); err != nil {
			t.Fatal(err)
		}
		_, err := resolveScanPlanWithModules(context.Background(), ScanOptions{TemplateID: "forged-smb1"},
			func(context.Context, string) (*Template, error) { return &forged, nil }, resolver, nil)
		if err == nil || !strings.Contains(err.Error(), `invalid value for policy argument "check_smb1"`) {
			t.Fatalf("expected invalid check_smb1 rejection, got %v", err)
		}
	})
}

// TestSMBNegotiateSMB1FailClosed runs against a scanner that does not register
// smb.negotiate_v1. The module stays admissible, profiles without check_smb1
// behave as before, and check_smb1 fails closed before any connection.
func TestSMBNegotiateSMB1FailClosed(t *testing.T) {
	client, err := scribe.NewHTTPClient(scribe.HTTPOptions{})
	if err != nil {
		t.Fatal(err)
	}
	registered := scribe.Functions(client)
	client.Close()
	if _, ok := registered["smb.negotiate_v1"]; ok {
		t.Fatal("this scanner registers smb.negotiate_v1; run the fail-closed check against one that does not")
	}
	_, hasSMB2 := registered["smb.negotiate"]

	resolver := smbTestResolver(t)
	smb1Accepted := smb1NegotiateReply(0, 17, 0)
	smb21SigningOptional := buildSMBProfileFrame(0x0210, 0x0001, 0)

	t.Run("check_smb1 is denied before any connection", func(t *testing.T) {
		target := startSMBDualResponder(t, smb1Accepted, smb21SigningOptional)
		run := runSMBProfile(t, resolver, `{
			"id": "smb1-fail-closed",
			"enabled_scripts": ["scribe:smb-negotiate"],
			"scribe_policy_args": {"smb-negotiate": {
				"check_smb1": true,
				"require_signing": true,
				"policy_id": "corp-smb-signing-v1",
				"vantage_class": "internal"
			}}
		}`, []sirius.Port{smbPort(target.port, "microsoft-ds")})
		target.settle()
		if target.total() != 0 {
			t.Fatalf("fail-closed run opened %d connections", target.total())
		}
		if len(run.submissions) != 0 {
			t.Fatalf("fail-closed run submitted %+v", run.submissions)
		}
		failures, _ := run.summary["failures"].([]string)
		if summaryInt(t, run.summary, "failed") != 1 || summaryInt(t, run.summary, "completed") != 0 ||
			summaryInt(t, run.summary, "records") != 0 || len(failures) != 1 ||
			!strings.Contains(failures[0], `capability "smb.negotiate_v1" denied`) {
			t.Fatalf("unexpected fail-closed summary: %#v", run.summary)
		}
		if unsupported, _ := run.summary["unsupported_modules"].([]string); !slices.Contains(unsupported, "smb-negotiate") {
			t.Fatalf("unsupported_modules = %#v", run.summary["unsupported_modules"])
		}
	})

	t.Run("profiles without check_smb1 are unchanged", func(t *testing.T) {
		target := startSMBDualResponder(t, smb1Accepted, smb21SigningOptional)
		run := runSMBProfile(t, resolver, `{
			"id": "signing-on-older-scanner",
			"enabled_scripts": ["scribe:smb-negotiate"],
			"scribe_policy_args": {"smb-negotiate": {
				"require_signing": true,
				"policy_id": "corp-smb-signing-v1",
				"vantage_class": "internal"
			}}
		}`, []sirius.Port{smbPort(target.port, "microsoft-ds")})
		target.settle()
		if target.smb1Hits.Load() != 0 {
			t.Fatalf("profile without check_smb1 sent %d SMBv1 requests", target.smb1Hits.Load())
		}
		if !hasSMB2 {
			// This scanner has neither SMB capability, as before the fold:
			// smb.negotiate is denied with zero connections.
			failures, _ := run.summary["failures"].([]string)
			if target.total() != 0 || len(run.submissions) != 0 || summaryInt(t, run.summary, "failed") != 1 ||
				len(failures) != 1 || !strings.Contains(failures[0], `capability "smb.negotiate" denied`) {
				t.Fatalf("unexpected result without smb.negotiate: hits=%d subs=%d summary=%#v", target.total(), len(run.submissions), run.summary)
			}
			return
		}
		if target.smb2Hits.Load() != 1 || summaryInt(t, run.summary, "completed") != 1 || summaryInt(t, run.summary, "failed") != 0 {
			t.Fatalf("hits smb2=%d summary=%#v", target.smb2Hits.Load(), run.summary)
		}
		got := vulnsByPort(t, run)
		if len(got) != 1 {
			t.Fatalf("got %d records, want 1: %+v", len(got), got)
		}
		if _, ok := got[vidAtPort{target.port, "SCRIBE-SMB-NEGOTIATE-SIGNING-OPTIONAL"}]; !ok {
			t.Fatalf("missing SIGNING-OPTIONAL: %+v", got)
		}
	})
}
