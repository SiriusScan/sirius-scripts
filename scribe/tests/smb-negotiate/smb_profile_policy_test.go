package scan

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SiriusScan/app-scanner/internal/scribe"
)

func buildSMBProfileFrame(dialect uint16, securityMode uint16, capabilities uint32, include311Contexts bool) []byte {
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
	if include311Contexts {
		binary.LittleEndian.PutUint16(fixed[6:8], 2)
		binary.LittleEndian.PutUint32(fixed[60:64], 128)
		body.Write(hdr)
		body.Write(fixed)

		preauth := make([]byte, 8+6+32)
		binary.LittleEndian.PutUint16(preauth[0:2], 0x0001)
		binary.LittleEndian.PutUint16(preauth[2:4], 38)
		binary.LittleEndian.PutUint16(preauth[8:10], 1)
		binary.LittleEndian.PutUint16(preauth[10:12], 32)
		binary.LittleEndian.PutUint16(preauth[12:14], 0x0001)
		body.Write(preauth)
		body.Write([]byte{0, 0})

		enc := make([]byte, 8+4)
		binary.LittleEndian.PutUint16(enc[0:2], 0x0002)
		binary.LittleEndian.PutUint16(enc[2:4], 4)
		binary.LittleEndian.PutUint16(enc[8:10], 1)
		binary.LittleEndian.PutUint16(enc[10:12], 0x0002)
		body.Write(enc)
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

	// 1. Complete legitimate SMB 3.1.1 signing-optional with false supplied labels (http/nginx).
	opt311Port, opt311Hits, opt311Cap := startSMBProfileResponder(t, buildSMBProfileFrame(0x0311, 0x0001, 0, true))
	// 2. Complete legitimate SMB 2.1 signing-optional with unknown service label.
	opt21Port, opt21Hits, _ := startSMBProfileResponder(t, buildSMBProfileFrame(0x0210, 0x0001, 0x00000040, false))
	// 3. Complete legitimate SMB 3.1.1 signing-required with false vulnerable labels.
	reqPort, reqHits, _ := startSMBProfileResponder(t, buildSMBProfileFrame(0x0311, 0x0003, 0, true))
	// 4. Malformed / partial SMB response.
	partialPort, partialHits, _ := startSMBProfileResponder(t, buildSMBProfileFrame(0x0210, 0x0001, 0, false)[:45])
	// 5. Unknown / non-SMB HTTP service.
	httpPort, httpHits, _ := startSMBProfileResponder(t, []byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"))

	facts := scribe.HostFacts{
		IP:       "127.0.0.1",
		Hostname: "smb.local",
		Ports: []scribe.PortFact{
			{Port: opt311Port, Protocol: "tcp", State: "open", Service: "http", Product: "nginx", Version: "1.24.0"},
			{Port: opt21Port, Protocol: "tcp", State: "open", Service: ""},
			{Port: reqPort, Protocol: "tcp", State: "open", Service: "microsoft-ds", Product: "Samba", Version: "3.0-signing-optional"},
			{Port: partialPort, Protocol: "tcp", State: "open", Service: "microsoft-ds"},
			{Port: httpPort, Protocol: "tcp", State: "open", Service: "unknown"},
		},
	}

	// A. Community profile with active signing policy -> exactly 2 findings (opt311 + opt21).
	var profile Template
	if err := json.Unmarshal([]byte(`{
		"id": "smb-signing-profile",
		"enabled_scripts": ["scribe:smb-negotiate"],
		"scribe_policy_args": {
			"smb-negotiate": {
				"require_signing": true,
				"policy_id": "corp-smb-signing-v1",
				"vantage_class": "internal"
			}
		}
	}`), &profile); err != nil {
		t.Fatal(err)
	}
	plan := admit(t, profile, resolver)
	records, summary, err := runner.RunForHost(ctx, facts, scribe.Selection{
		IDs:        plan.scribeSelection,
		PolicyArgs: plan.scribePolicyArgs,
	})
	if err != nil {
		t.Fatal(err)
	}
	if summary.Completed != 5 || summary.Failed != 0 || summary.Skipped != 0 || len(summary.Unsupported) != 0 {
		t.Fatalf("unexpected summary: %+v", summary)
	}
	if opt311Hits() != 1 || opt21Hits() != 1 || reqHits() != 1 || partialHits() != 1 || httpHits() != 1 {
		t.Fatalf("hits 311=%d 21=%d req=%d partial=%d http=%d", opt311Hits(), opt21Hits(), reqHits(), partialHits(), httpHits())
	}
	reqWire, extra := opt311Cap()
	if extra != 0 || len(reqWire) < 104 || reqWire[0] != 0x00 || !bytes.Equal(reqWire[4:8], []byte{0xFE, 'S', 'M', 'B'}) {
		t.Fatalf("unexpected wire request len=%d extra=%d", len(reqWire), extra)
	}
	if len(records) != 2 {
		t.Fatalf("got %d records, want 2: %+v", len(records), records)
	}

	byPort := map[int]map[string]any{}
	for _, rec := range records {
		if rec.VID != "SCRIBE-SMB-NEGOTIATE-SIGNING-OPTIONAL" || rec.Severity != "medium" || rec.RiskScore != 5.0 || rec.Confidence != 0.9 {
			t.Fatalf("unexpected mapped record: %+v", rec)
		}
		port, ok := rec.Metadata["port"].(int)
		if !ok {
			t.Fatalf("missing int port in metadata: %#v", rec.Metadata)
		}
		fm, ok := rec.Metadata["finding_metadata"].(map[string]any)
		if !ok {
			t.Fatalf("missing finding_metadata: %#v", rec.Metadata)
		}
		byPort[port] = fm
	}

	fm311 := byPort[opt311Port]
	if fm311 == nil {
		t.Fatalf("missing SMB 3.1.1 finding for port %d", opt311Port)
	}
	if fm311["dialect"] != "3.1.1" || fm311["dialect_revision"] != "0x0311" ||
		fm311["signing_enabled"] != true || fm311["signing_required"] != false ||
		fm311["encryption_capable"] != true || fm311["observation_complete"] != true ||
		fm311["policy_id"] != "corp-smb-signing-v1" || fm311["vantage_class"] != "internal" ||
		fm311["policy_match"] != true || fm311["preauth_integrity_hash"] != "SHA-512" ||
		fm311["encryption_cipher"] != "AES-128-GCM" {
		t.Fatalf("unexpected SMB 3.1.1 finding_metadata: %#v", fm311)
	}
	limits311 := stringSlice(t, fm311["dialect_limits"])
	if !slices.Contains(limits311, "smb1_not_probed") || !slices.Contains(limits311, "session_or_share_encryption_enforcement_unobserved") {
		t.Fatalf("unexpected SMB 3.1.1 dialect_limits: %v", limits311)
	}

	fm21 := byPort[opt21Port]
	if fm21 == nil {
		t.Fatalf("missing SMB 2.1 finding for port %d", opt21Port)
	}
	if fm21["dialect"] != "2.1" || fm21["signing_required"] != false || fm21["encryption_capable"] != false || fm21["observation_complete"] != true {
		t.Fatalf("unexpected SMB 2.1 finding_metadata: %#v", fm21)
	}
	limits21 := stringSlice(t, fm21["dialect_limits"])
	if !slices.Contains(limits21, "smb2_lacks_smb_encryption") {
		t.Fatalf("unexpected SMB 2.1 dialect_limits: %v", limits21)
	}

	// B. Missing policy in Community profile -> 0 findings even on the same signing-optional endpoints.
	profile.ScribePolicyArgs = nil
	noPolicyPlan := admit(t, profile, resolver)
	noPolicyRecords, noPolicySummary, err := runner.RunForHost(ctx, facts, scribe.Selection{IDs: noPolicyPlan.scribeSelection})
	if err != nil {
		t.Fatal(err)
	}
	if noPolicySummary.Completed != 5 || len(noPolicyRecords) != 0 {
		t.Fatalf("missing policy produced records=%d summary=%+v", len(noPolicyRecords), noPolicySummary)
	}

	// C. Admission rejects caller-supplied evidence in scribe_policy_args.
	var forged Template
	if err := json.Unmarshal([]byte(`{
		"id": "forged-profile",
		"enabled_scripts": ["scribe:smb-negotiate"],
		"scribe_policy_args": {
			"smb-negotiate": {
				"require_signing": true,
				"policy_id": "corp-smb-signing-v1",
				"vantage_class": "internal",
				"signing_required": false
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
