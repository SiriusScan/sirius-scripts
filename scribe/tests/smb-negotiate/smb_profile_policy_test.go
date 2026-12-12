package scan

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
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SiriusScan/app-scanner/internal/scribe"
	"github.com/SiriusScan/go-api/sirius"
)

func buildSMBProfileFrame(dialect uint16, securityMode uint16, capabilities uint32, contexts ...struct {
	ctxType uint16
	data    []byte
}) []byte {
	hdr := make([]byte, 64)
	copy(hdr[0:4], []byte{0xFE, 'S', 'M', 'B'})
	binary.LittleEndian.PutUint16(hdr[4:6], 64)
	binary.LittleEndian.PutUint16(hdr[14:16], 1)
	binary.LittleEndian.PutUint32(hdr[16:20], 0x00000001)

	fixed := make([]byte, 64)
	binary.LittleEndian.PutUint16(fixed[0:2], 65)
	binary.LittleEndian.PutUint16(fixed[2:4], securityMode)
	binary.LittleEndian.PutUint16(fixed[4:6], dialect)
	binary.LittleEndian.PutUint32(fixed[24:28], capabilities)
	binary.LittleEndian.PutUint32(fixed[28:32], 8388608)
	binary.LittleEndian.PutUint32(fixed[32:36], 8388608)
	binary.LittleEndian.PutUint32(fixed[36:40], 8388608)

	var body bytes.Buffer
	if len(contexts) > 0 {
		binary.LittleEndian.PutUint16(fixed[6:8], uint16(len(contexts)))
		binary.LittleEndian.PutUint32(fixed[60:64], 128)
		body.Write(hdr)
		body.Write(fixed)
		for i, c := range contexts {
			ch := make([]byte, 8)
			binary.LittleEndian.PutUint16(ch[0:2], c.ctxType)
			binary.LittleEndian.PutUint16(ch[2:4], uint16(len(c.data)))
			body.Write(ch)
			body.Write(c.data)
			if i+1 < len(contexts) {
				if rem := body.Len() % 8; rem != 0 {
					body.Write(make([]byte, 8-rem))
				}
			}
		}
	} else {
		body.Write(hdr)
		body.Write(fixed)
	}

	payload := body.Bytes()
	frame := make([]byte, 4+len(payload))
	frame[0] = 0x00
	frame[1] = byte(len(payload) >> 16)
	frame[2] = byte(len(payload) >> 8)
	frame[3] = byte(len(payload))
	copy(frame[4:], payload)
	return frame
}

func smb311PreauthCtx() struct {
	ctxType uint16
	data    []byte
} {
	d := make([]byte, 6+32)
	binary.LittleEndian.PutUint16(d[0:2], 1)
	binary.LittleEndian.PutUint16(d[2:4], 32)
	binary.LittleEndian.PutUint16(d[4:6], 0x0001)
	return struct {
		ctxType uint16
		data    []byte
	}{ctxType: 0x0001, data: d}
}

func smb311EncCtx(cipherID uint16) struct {
	ctxType uint16
	data    []byte
} {
	d := make([]byte, 4)
	binary.LittleEndian.PutUint16(d[0:2], 1)
	binary.LittleEndian.PutUint16(d[2:4], cipherID)
	return struct {
		ctxType uint16
		data    []byte
	}{ctxType: 0x0002, data: d}
}

func startSMBProfileResponder(t *testing.T, wire []byte) (int, func() int, func() ([]byte, int)) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var hits atomic.Int64
	var mu sync.Mutex
	var firstReq []byte
	var extraBytes int
	var connWG sync.WaitGroup
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			hits.Add(1)
			connWG.Add(1)
			wg.Add(1)
			go func(conn net.Conn) {
				defer wg.Done()
				defer connWG.Done()
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
				buf := make([]byte, 4096)
				n, _ := conn.Read(buf)
				mu.Lock()
				if firstReq == nil {
					firstReq = append([]byte(nil), buf[:n]...)
				}
				mu.Unlock()
				if len(wire) > 0 {
					_, _ = conn.Write(wire)
				}
				tail, _ := io.ReadAll(conn)
				mu.Lock()
				extraBytes += len(tail)
				mu.Unlock()
			}(c)
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		wg.Wait()
	})
	return ln.Addr().(*net.TCPAddr).Port,
		func() int { return int(hits.Load()) },
		func() ([]byte, int) {
			connWG.Wait()
			mu.Lock()
			defer mu.Unlock()
			return append([]byte(nil), firstReq...), extraBytes
		}
}

func stringSlice(t *testing.T, raw any) []string {
	t.Helper()
	list, ok := raw.([]any)
	if !ok {
		t.Fatalf("expected []any, got %T (%#v)", raw, raw)
	}
	out := make([]string, len(list))
	for i, item := range list {
		s, ok := item.(string)
		if !ok {
			t.Fatalf("expected string element at %d, got %T", i, item)
		}
		out[i] = s
	}
	return out
}

type submittedVuln struct {
	VID        string         `json:"vid"`
	Title      string         `json:"title"`
	Severity   string         `json:"severity"`
	RiskScore  float64        `json:"riskScore"`
	Confidence float64        `json:"confidence"`
	Metadata   map[string]any `json:"metadata"`
}

type submittedHostRequest struct {
	Host struct {
		IP              string          `json:"ip"`
		Vulnerabilities []submittedVuln `json:"vulnerabilities"`
	} `json:"host"`
	Source struct {
		Name string `json:"name"`
	} `json:"source"`
}

func runSerializedScribePhase(t *testing.T, resolver *scribeRuntime, profileJSON string, ports []sirius.Port) []submittedHostRequest {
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
	sm := &ScanManager{
		ctx:           ctx,
		apiBaseURL:    api.URL,
		apiHTTPClient: api.Client(),
		logger:        &memoryScanLogger{},
		scribe:        resolver,
	}
	sm.scribeSelection = plan.scribeSelection
	sm.scribePolicyArgs = plan.scribePolicyArgs
	var tally inventoryReportTally
	sm.runScribePhase(ctx, "127.0.0.1", sirius.Host{IP: "127.0.0.1", Hostname: "smb.local", Ports: ports}, nil, nil, &tally)

	mu.Lock()
	defer mu.Unlock()
	return append([]submittedHostRequest(nil), submissions...)
}

func TestRegisteredSMBNegotiateCommunityProfilePolicyArgs(t *testing.T) {
	root := os.Getenv("SMB_CATALOG_REPO")
	if root == "" {
		t.Fatal("SMB_CATALOG_REPO is required")
	}

	ctx := context.Background()
	catalog := scribe.NewCatalog(root, nil)
	if err := catalog.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()
	resolver := &scribeRuntime{catalog: catalog, runner: runner}

	// 1. SMB 3.1.1 (AES-128-GCM), signing optional, false labels (http/nginx)
	opt311Port, opt311Hits, opt311Cap := startSMBProfileResponder(t, buildSMBProfileFrame(0x0311, 0x0001, 0, smb311PreauthCtx(), smb311EncCtx(0x0002)))
	// 2. SMB 2.1 (pre-SMB3), signing optional, unknown service label
	opt21Port, opt21Hits, _ := startSMBProfileResponder(t, buildSMBProfileFrame(0x0210, 0x0001, 0x00000040))
	// 3. SMB 2.1 (pre-SMB3), signing required
	req21Port, req21Hits, _ := startSMBProfileResponder(t, buildSMBProfileFrame(0x0210, 0x0003, 0))
	// 4. SMB 3.1.1 (AES-256-GCM), signing required, false vulnerable labels
	req311Port, req311Hits, _ := startSMBProfileResponder(t, buildSMBProfileFrame(0x0311, 0x0003, 0, smb311PreauthCtx(), smb311EncCtx(0x0004)))
	// 5. SMB 3.1.1 (CipherId=0, ambiguous encryption), signing optional
	ambig311Port, ambig311Hits, _ := startSMBProfileResponder(t, buildSMBProfileFrame(0x0311, 0x0001, 0, smb311PreauthCtx(), smb311EncCtx(0x0000)))
	// 6. SMB 3.0.2 (no SMB2_GLOBAL_CAP_ENCRYPTION, ambiguous encryption), signing required
	ambig302Port, ambig302Hits, _ := startSMBProfileResponder(t, buildSMBProfileFrame(0x0302, 0x0003, 0))
	// 7. Malformed / partial SMB response
	partialPort, partialHits, _ := startSMBProfileResponder(t, buildSMBProfileFrame(0x0210, 0x0001, 0)[:45])
	// 8. Unknown / non-SMB HTTP service
	httpPort, httpHits, _ := startSMBProfileResponder(t, []byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"))

	ports := []sirius.Port{
		{Number: opt311Port, Protocol: "tcp", State: "open", ServiceName: "http", ServiceProduct: "nginx", ServiceVersion: "1.24.0"},
		{Number: opt21Port, Protocol: "tcp", State: "open", ServiceName: ""},
		{Number: req21Port, Protocol: "tcp", State: "open", ServiceName: "microsoft-ds"},
		{Number: req311Port, Protocol: "tcp", State: "open", ServiceName: "microsoft-ds", ServiceProduct: "Samba", ServiceVersion: "3.0-signing-optional"},
		{Number: ambig311Port, Protocol: "tcp", State: "open", ServiceName: "microsoft-ds"},
		{Number: ambig302Port, Protocol: "tcp", State: "open", ServiceName: "microsoft-ds"},
		{Number: partialPort, Protocol: "tcp", State: "open", ServiceName: "microsoft-ds"},
		{Number: httpPort, Protocol: "tcp", State: "open", ServiceName: "unknown"},
	}

	// A. Combined saved profile (independent signing + encryption policies) -> verify serialized POST /host/with-source JSON!
	combinedSubs := runSerializedScribePhase(t, resolver, `{
		"id": "smb-signing-and-encryption-profile",
		"enabled_scripts": ["scribe:smb-negotiate"],
		"scribe_policy_args": {
			"smb-negotiate": {
				"require_signing": true,
				"policy_id": "corp-smb-signing-v1",
				"require_encryption": true,
				"encryption_policy_id": "corp-smb-encryption-v1",
				"vantage_class": "internal"
			}
		}
	}`, ports)

	if len(combinedSubs) != 1 || combinedSubs[0].Source.Name != "scribe" || combinedSubs[0].Host.IP != "127.0.0.1" {
		t.Fatalf("unexpected serialized submissions: %+v", combinedSubs)
	}
	if opt311Hits() != 1 || opt21Hits() != 1 || req21Hits() != 1 || req311Hits() != 1 ||
		ambig311Hits() != 1 || ambig302Hits() != 1 || partialHits() != 1 || httpHits() != 1 {
		t.Fatalf("hits mismatch: 311opt=%d 21opt=%d 21req=%d 311req=%d ambig311=%d ambig302=%d partial=%d http=%d",
			opt311Hits(), opt21Hits(), req21Hits(), req311Hits(), ambig311Hits(), ambig302Hits(), partialHits(), httpHits())
	}
	reqWire, extra := opt311Cap()
	if extra != 0 || len(reqWire) < 104 || reqWire[0] != 0x00 || !bytes.Equal(reqWire[4:8], []byte{0xFE, 'S', 'M', 'B'}) {
		t.Fatalf("unexpected wire request len=%d extra=%d", len(reqWire), extra)
	}

	// Expected findings across the 8 ports in the single serialized Community submission:
	// - opt311Port:   SIGNING-OPTIONAL only (3.1.1 AES-128-GCM satisfies encryption)
	// - opt21Port:    BOTH SIGNING-OPTIONAL and SMB-ENCRYPTION-UNSUPPORTED
	// - req21Port:    SMB-ENCRYPTION-UNSUPPORTED only (signing required satisfies signing)
	// - req311Port:   0 findings
	// - ambig311Port: SIGNING-OPTIONAL only (3.1.1 CipherId=0 is ambiguous for encryption; NO unsupported finding)
	// - ambig302Port: 0 findings (signing required; 3.0.2 w/o cap is ambiguous for encryption)
	// - partialPort:  0 findings
	// - httpPort:     0 findings
	// Total = 5 findings.
	vulns := combinedSubs[0].Host.Vulnerabilities
	if len(vulns) != 5 {
		t.Fatalf("got %d serialized vulnerabilities, want 5: %+v", len(vulns), vulns)
	}

	type portVID struct {
		port int
		vid  string
	}
	got := map[portVID]submittedVuln{}
	for _, v := range vulns {
		pFloat, ok := v.Metadata["port"].(float64)
		if !ok {
			t.Fatalf("missing serialized numeric port: %#v", v.Metadata)
		}
		got[portVID{port: int(pFloat), vid: v.VID}] = v
	}

	// Check opt21Port emitted BOTH conditions with distinct policy_ids and exact JSON types.
	vSign21, ok := got[portVID{opt21Port, "SCRIBE-SMB-NEGOTIATE-SIGNING-OPTIONAL"}]
	if !ok {
		t.Fatalf("missing SIGNING-OPTIONAL on opt21Port (%d)", opt21Port)
	}
	fmSign21 := vSign21.Metadata["finding_metadata"].(map[string]any)
	if fmSign21["dialect"] != "2.1" || fmSign21["signing_required"] != false || fmSign21["encryption_capable"] != false ||
		fmSign21["observation_complete"] != true || fmSign21["policy_id"] != "corp-smb-signing-v1" ||
		fmSign21["vantage_class"] != "internal" || fmSign21["policy_match"] != true {
		t.Fatalf("unexpected opt21 SIGNING-OPTIONAL metadata: %#v", fmSign21)
	}

	vEnc21, ok := got[portVID{opt21Port, "SCRIBE-SMB-NEGOTIATE-SMB-ENCRYPTION-UNSUPPORTED"}]
	if !ok {
		t.Fatalf("missing SMB-ENCRYPTION-UNSUPPORTED on opt21Port (%d)", opt21Port)
	}
	if vEnc21.Severity != "medium" || vEnc21.RiskScore != 5.0 || vEnc21.Confidence != 0.9 {
		t.Fatalf("unexpected vEnc21 scores: %+v", vEnc21)
	}
	fmEnc21 := vEnc21.Metadata["finding_metadata"].(map[string]any)
	if fmEnc21["evidence_class"] != "policy" || fmEnc21["dialect"] != "2.1" || fmEnc21["dialect_revision"] != "0x0210" ||
		fmEnc21["signing_required"] != false || fmEnc21["encryption_capable"] != false ||
		fmEnc21["observation_complete"] != true || fmEnc21["full_smb3_dialect_offer"] != true ||
		fmEnc21["policy_id"] != "corp-smb-encryption-v1" || fmEnc21["vantage_class"] != "internal" ||
		fmEnc21["policy_match"] != true {
		t.Fatalf("unexpected opt21 SMB-ENCRYPTION-UNSUPPORTED metadata: %#v", fmEnc21)
	}
	if !slices.Contains(stringSlice(t, fmEnc21["dialect_limits"]), "ms_smb2_greatest_common_dialect_assumed") {
		t.Fatalf("missing MS-SMB2 dialect limit on opt21: %#v", fmEnc21["dialect_limits"])
	}

	// Check req21Port emitted ONLY SMB-ENCRYPTION-UNSUPPORTED with signing_required=true.
	vEncReq21, ok := got[portVID{req21Port, "SCRIBE-SMB-NEGOTIATE-SMB-ENCRYPTION-UNSUPPORTED"}]
	if !ok {
		t.Fatalf("missing SMB-ENCRYPTION-UNSUPPORTED on req21Port (%d)", req21Port)
	}
	if vEncReq21.Metadata["finding_metadata"].(map[string]any)["signing_required"] != true {
		t.Fatalf("expected signing_required=true on req21Port: %#v", vEncReq21.Metadata["finding_metadata"])
	}
	if _, bad := got[portVID{req21Port, "SCRIBE-SMB-NEGOTIATE-SIGNING-OPTIONAL"}]; bad {
		t.Fatalf("unexpected SIGNING-OPTIONAL on signing-required req21Port")
	}

	// Check opt311Port and ambig311Port emitted ONLY SIGNING-OPTIONAL (no encryption finding!).
	if _, ok := got[portVID{opt311Port, "SCRIBE-SMB-NEGOTIATE-SIGNING-OPTIONAL"}]; !ok {
		t.Fatalf("missing SIGNING-OPTIONAL on opt311Port")
	}
	if _, ok := got[portVID{ambig311Port, "SCRIBE-SMB-NEGOTIATE-SIGNING-OPTIONAL"}]; !ok {
		t.Fatalf("missing SIGNING-OPTIONAL on ambig311Port")
	}
	if _, bad := got[portVID{ambig311Port, "SCRIBE-SMB-NEGOTIATE-SMB-ENCRYPTION-UNSUPPORTED"}]; bad {
		t.Fatalf("ambiguous SMB 3.1.1 CipherId=0 must not emit SMB-ENCRYPTION-UNSUPPORTED")
	}

	// B. Independent signing-only saved profile on opt21Port -> ONLY SIGNING-OPTIONAL (preserves independent signing policy!)
	signingOnlySubs := runSerializedScribePhase(t, resolver, `{
		"id": "smb-signing-only-profile",
		"enabled_scripts": ["scribe:smb-negotiate"],
		"scribe_policy_args": {
			"smb-negotiate": {
				"require_signing": true,
				"policy_id": "corp-smb-signing-v1",
				"vantage_class": "internal"
			}
		}
	}`, []sirius.Port{{Number: opt21Port, Protocol: "tcp", State: "open"}})
	if len(signingOnlySubs) != 1 || len(signingOnlySubs[0].Host.Vulnerabilities) != 1 ||
		signingOnlySubs[0].Host.Vulnerabilities[0].VID != "SCRIBE-SMB-NEGOTIATE-SIGNING-OPTIONAL" {
		t.Fatalf("signing-only profile unexpected result: %+v", signingOnlySubs)
	}

	// C. Independent encryption-only saved profile on opt21Port -> ONLY SMB-ENCRYPTION-UNSUPPORTED!
	encOnlySubs := runSerializedScribePhase(t, resolver, `{
		"id": "smb-encryption-only-profile",
		"enabled_scripts": ["scribe:smb-negotiate"],
		"scribe_policy_args": {
			"smb-negotiate": {
				"require_encryption": true,
				"encryption_policy_id": "corp-smb-encryption-v1",
				"vantage_class": "internal"
			}
		}
	}`, []sirius.Port{{Number: opt21Port, Protocol: "tcp", State: "open"}})
	if len(encOnlySubs) != 1 || len(encOnlySubs[0].Host.Vulnerabilities) != 1 ||
		encOnlySubs[0].Host.Vulnerabilities[0].VID != "SCRIBE-SMB-NEGOTIATE-SMB-ENCRYPTION-UNSUPPORTED" {
		t.Fatalf("encryption-only profile unexpected result: %+v", encOnlySubs)
	}

	// D. Missing policy in saved profile -> 0 submissions!
	noPolicySubs := runSerializedScribePhase(t, resolver, `{
		"id": "smb-no-policy-profile",
		"enabled_scripts": ["scribe:smb-negotiate"]
	}`, []sirius.Port{{Number: opt21Port, Protocol: "tcp", State: "open"}})
	if len(noPolicySubs) != 0 {
		t.Fatalf("missing policy must produce 0 submissions, got %d", len(noPolicySubs))
	}

	// E. Admission rejects forged caller-supplied evidence in scribe_policy_args.
	var forged Template
	if err := json.Unmarshal([]byte(`{
		"id": "forged-profile",
		"enabled_scripts": ["scribe:smb-negotiate"],
		"scribe_policy_args": {
			"smb-negotiate": {
				"require_encryption": true,
				"encryption_policy_id": "corp-smb-encryption-v1",
				"vantage_class": "internal",
				"encryption_capable": false
			}
		}
	}`), &forged); err != nil {
		t.Fatal(err)
	}
	_, err = resolveScanPlanWithModules(ctx, ScanOptions{TemplateID: "forged-profile"},
		func(context.Context, string) (*Template, error) { return &forged, nil }, resolver, nil)
	if err == nil || !strings.Contains(err.Error(), "undeclared policy argument") {
		t.Fatalf("expected undeclared policy argument rejection, got %v", err)
	}
}
