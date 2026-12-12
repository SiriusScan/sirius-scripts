package scan

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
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
	"unicode/utf8"

	"github.com/SiriusScan/app-scanner/internal/scribe"
	"github.com/SiriusScan/go-api/sirius"
	sdk "github.com/SiriusScan/scribe"
	"github.com/SiriusScan/scribe/runtime/lua54"
)

type nfsFixtureLogger struct {
	memoryScanLogger
	mu      sync.Mutex
	results []map[string]any
}

func (l *nfsFixtureLogger) LogToolExecution(_ string, _ string, _ string, _ time.Duration, _ bool, result map[string]any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.results = append(l.results, result)
}

func (l *nfsFixtureLogger) lastScribeResult() map[string]any {
	l.mu.Lock()
	defer l.mu.Unlock()
	for i := len(l.results) - 1; i >= 0; i-- {
		if _, ok := l.results[i]["completed"]; ok {
			return l.results[i]
		}
	}
	return nil
}

type mockNFSExport struct {
	dir    string
	groups []string
}

func appendNFSXDRString(dst []byte, s string) []byte {
	dst = binary.BigEndian.AppendUint32(dst, uint32(len(s)))
	dst = append(dst, s...)
	for len(dst)%4 != 0 {
		dst = append(dst, 0)
	}
	return dst
}

func buildNFSMountExportReply(xid, acceptStat uint32, exports []mockNFSExport) []byte {
	var out []byte
	out = binary.BigEndian.AppendUint32(out, xid)
	out = binary.BigEndian.AppendUint32(out, 1) // REPLY
	out = binary.BigEndian.AppendUint32(out, 0) // MSG_ACCEPTED
	out = binary.BigEndian.AppendUint32(out, 0) // AUTH_NULL verf flavor
	out = binary.BigEndian.AppendUint32(out, 0) // AUTH_NULL verf len
	out = binary.BigEndian.AppendUint32(out, acceptStat)
	if acceptStat != 0 {
		return out
	}
	for _, exp := range exports {
		out = binary.BigEndian.AppendUint32(out, 1) // hasNode
		out = appendNFSXDRString(out, exp.dir)
		for _, g := range exp.groups {
			out = binary.BigEndian.AppendUint32(out, 1) // hasGroup
			out = appendNFSXDRString(out, g)
		}
		out = binary.BigEndian.AppendUint32(out, 0) // end groups
	}
	out = binary.BigEndian.AppendUint32(out, 0) // end exports
	return out
}

func startMockNFSTCPServer(t *testing.T, handler func(conn net.Conn)) (int, func()) {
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

func startMockNFSUDPServer(t *testing.T, handler func(req []byte) []byte) (int, func()) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		buf := make([]byte, 8192)
		for {
			n, remote, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			req := append([]byte(nil), buf[:n]...)
			if resp := handler(req); resp != nil {
				_, _ = pc.WriteTo(resp, remote)
			}
		}
	}()
	port := pc.LocalAddr().(*net.UDPAddr).Port
	return port, func() {
		_ = pc.Close()
		wg.Wait()
	}
}

func nfsTCPReplyHandler(acceptStat uint32, exports []mockNFSExport, versSeen *atomic.Uint32) func(net.Conn) {
	return func(c net.Conn) {
		var hdr [4]byte
		if _, err := io.ReadFull(c, hdr[:]); err != nil {
			return
		}
		callLen := int(binary.BigEndian.Uint32(hdr[:]) & 0x7fffffff)
		call := make([]byte, callLen)
		if _, err := io.ReadFull(c, call); err != nil || len(call) < 24 {
			return
		}
		xid := binary.BigEndian.Uint32(call[0:4])
		if versSeen != nil {
			versSeen.Store(binary.BigEndian.Uint32(call[16:20]))
		}
		reply := buildNFSMountExportReply(xid, acceptStat, exports)
		frame := make([]byte, 4+len(reply))
		binary.BigEndian.PutUint32(frame[0:4], 0x80000000|uint32(len(reply)))
		copy(frame[4:], reply)
		_, _ = c.Write(frame)
	}
}

func nfsUDPReplyHandler(acceptStat uint32, exports []mockNFSExport, versSeen *atomic.Uint32) func([]byte) []byte {
	return func(call []byte) []byte {
		if len(call) < 24 {
			return nil
		}
		xid := binary.BigEndian.Uint32(call[0:4])
		if versSeen != nil {
			versSeen.Store(binary.BigEndian.Uint32(call[16:20]))
		}
		return buildNFSMountExportReply(xid, acceptStat, exports)
	}
}

func evalNFSDirectVerdict(t *testing.T, catalog *scribe.Catalog, target sdk.Target, args map[string]any) sdk.Result {
	t.Helper()
	mod, ok := catalog.Lookup("nfs-policy")
	if !ok {
		t.Fatal("nfs-policy not found in catalog")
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

func TestNFSPolicySavedProfile(t *testing.T) {
	ctx := context.Background()
	t.Setenv("SIRIUS_API_KEY", "fixture-key")
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	catalog := scribe.NewCatalog(os.Getenv("NFS_POLICY_REPO"), nil)
	if err := catalog.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()

	boolPtr := func(v bool) *bool { return &v }
	intPtr := func(v int) *int { return &v }

	worldExports := []mockNFSExport{
		{dir: "/srv/secret-payroll-2026", groups: []string{"*"}},
		{dir: "/opt/finance-backup", groups: []string{"10.10.0.0/24", "bastion01.corp.local"}},
	}
	restrictedExports := []mockNFSExport{
		{dir: "/srv/private-hr", groups: []string{"10.10.0.0/24", "backup01.corp.local"}},
		{dir: "/var/db-wal", groups: []string{"192.168.100.5"}},
	}

	for _, tc := range []struct {
		name                string
		protocol            string
		useTLS              bool
		vantage             string
		disallowWorld       *bool
		mountVersion        *int
		wrongPort           bool
		forged              bool
		tcpHandler          func(net.Conn)
		udpHandler          func([]byte) []byte
		wantVIDs            []string
		wantVerdict         sdk.Verdict
		wantReason          string
		wantExportCount     float64
		wantWorldCount      float64
		wantMountVer        uint32
		wantMinDials        int32
		wantMaxDials        int32
		checkDirectVerdict  bool
	}{
		{
			name:            "positive TCP mount v3 world export",
			protocol:        "tcp",
			vantage:         "external",
			tcpHandler:      nfsTCPReplyHandler(0, worldExports, nil),
			wantVIDs:        []string{"SCRIBE-NFS-POLICY-WORLD-EXPORT"},
			wantVerdict:     sdk.Vulnerable,
			wantExportCount: 2,
			wantWorldCount:  1,
			wantMountVer:    3,
			wantMinDials:    1,
			wantMaxDials:    1,
		},
		{
			name:            "positive UDP mount v1 nil-groups world export",
			protocol:        "udp",
			vantage:         "internal",
			mountVersion:    intPtr(1),
			udpHandler:      nfsUDPReplyHandler(0, []mockNFSExport{{dir: "/home/secret-users", groups: nil}}, nil),
			wantVIDs:        []string{"SCRIBE-NFS-POLICY-WORLD-EXPORT"},
			wantVerdict:     sdk.Vulnerable,
			wantExportCount: 1,
			wantWorldCount:  1,
			wantMountVer:    1,
			wantMinDials:    1,
			wantMaxDials:    1,
		},
		{
			name:               "clean TCP restricted exports only yields not_vulnerable",
			protocol:           "tcp",
			vantage:            "internal",
			tcpHandler:         nfsTCPReplyHandler(0, restrictedExports, nil),
			wantVerdict:        sdk.NotVulnerable,
			wantMinDials:       1,
			wantMaxDials:       1,
			checkDirectVerdict: true,
		},
		{
			name:               "clean disallow_world_export=false suppresses world finding",
			protocol:           "tcp",
			vantage:            "loopback",
			disallowWorld:      boolPtr(false),
			tcpHandler:         nfsTCPReplyHandler(0, worldExports, nil),
			wantVerdict:        sdk.NotVulnerable,
			wantMinDials:       1,
			wantMaxDials:       1,
			checkDirectVerdict: true,
		},
		{
			name:               "inconclusive empty or redacted exports yields unknown not not_vulnerable",
			protocol:           "tcp",
			vantage:            "external",
			tcpHandler:         nfsTCPReplyHandler(0, nil, nil),
			wantVerdict:        sdk.Unknown,
			wantReason:         "empty_or_redacted_exports",
			wantMinDials:       1,
			wantMaxDials:       1,
			checkDirectVerdict: true,
		},
		{
			name:               "inconclusive RPC PROG_MISMATCH yields unknown",
			protocol:           "udp",
			vantage:            "external",
			udpHandler:         nfsUDPReplyHandler(2, nil, nil),
			wantVerdict:        sdk.Unknown,
			wantMinDials:       1,
			wantMaxDials:       1,
			checkDirectVerdict: true,
		},
		{
			name:         "inconclusive non-RPC garbage reply yields unknown",
			protocol:     "tcp",
			vantage:      "external",
			tcpHandler:   func(c net.Conn) { _, _ = c.Write([]byte("SSH-2.0-OpenSSH_9.6\r\n")) },
			wantVerdict:  sdk.Unknown,
			wantMinDials: 1,
			wantMaxDials: 1,
		},
		{
			name:               "inconclusive unsupported mount_version=2 makes zero dials",
			protocol:           "tcp",
			vantage:            "internal",
			mountVersion:       intPtr(2),
			tcpHandler:         nfsTCPReplyHandler(0, worldExports, nil),
			wantVerdict:        sdk.Unknown,
			wantReason:         "unsupported_mount_version",
			wantMinDials:       0,
			wantMaxDials:       0,
			checkDirectVerdict: true,
		},
		{
			name:         "TLS target skipped with zero dials",
			protocol:     "tcp",
			useTLS:       true,
			vantage:      "external",
			tcpHandler:   nfsTCPReplyHandler(0, worldExports, nil),
			wantMinDials: 0,
			wantMaxDials: 0,
		},
		{
			name:         "wrong endpoint port skipped with zero dials",
			protocol:     "tcp",
			vantage:      "external",
			wrongPort:    true,
			tcpHandler:   nfsTCPReplyHandler(0, worldExports, nil),
			wantMinDials: 0,
			wantMaxDials: 0,
		},
		{
			name:       "forged undeclared policy arg rejected at admission",
			protocol:   "tcp",
			vantage:    "external",
			forged:     true,
			tcpHandler: nfsTCPReplyHandler(0, worldExports, nil),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var dialCount atomic.Int32
			var versSeen atomic.Uint32
			var port int
			var closeServer func()
			if tc.protocol == "udp" {
				baseHandler := tc.udpHandler
				if tc.wantMountVer > 0 {
					// Capture wire mount version when requested.
					if tc.mountVersion != nil && *tc.mountVersion == 1 {
						baseHandler = nfsUDPReplyHandler(0, []mockNFSExport{{dir: "/home/secret-users", groups: nil}}, &versSeen)
					}
				}
				port, closeServer = startMockNFSUDPServer(t, func(req []byte) []byte {
					dialCount.Add(1)
					return baseHandler(req)
				})
			} else {
				baseHandler := tc.tcpHandler
				if tc.wantMountVer == 3 {
					baseHandler = nfsTCPReplyHandler(0, worldExports, &versSeen)
				}
				port, closeServer = startMockNFSTCPServer(t, func(conn net.Conn) {
					dialCount.Add(1)
					baseHandler(conn)
				})
			}
			defer closeServer()

			var decoyHits atomic.Int32
			decoyPort, closeDecoy := startMockNFSTCPServer(t, func(conn net.Conn) {
				decoyHits.Add(1)
				nfsTCPReplyHandler(0, worldExports, nil)(conn)
			})
			defer closeDecoy()

			kv := &fakeKVStore{data: map[string]string{"scan:nfs-pol": encodeTestScan(t, activeTestScan("nfs-pol", 1))}}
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

			logger := &nfsFixtureLogger{}
			manager := &ScanManager{
				ctx: ctx, currentScanID: "nfs-pol", apiBaseURL: api.URL, apiHTTPClient: api.Client(),
				scanUpdater: &ScanUpdater{kvStore: kv, keyed: true}, kvStore: kv, logger: logger,
				scribe: &scribeRuntime{catalog: catalog, runner: runner},
			}

			selectedPort := port
			if tc.wrongPort {
				selectedPort = 1
			}
			extra := fmt.Sprintf(`,"vantage_class":%q`, tc.vantage)
			if tc.disallowWorld != nil {
				extra += fmt.Sprintf(`,"disallow_world_export":%t`, *tc.disallowWorld)
			}
			if tc.mountVersion != nil {
				extra += fmt.Sprintf(`,"mount_version":%d`, *tc.mountVersion)
			}
			if tc.forged {
				extra += `,"export_count":5`
			}

			var profile Template
			raw := fmt.Appendf(nil, `{
				"id":"nfs-pol","name":"NFS policy","type":"custom",
				"enabled_scripts":["scribe:nfs-policy"],
				"scan_options":{"scan_types":["vulnerability"]},
				"scribe_policy_args":{"nfs-policy":{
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

			serviceName := "mountd"
			if tc.useTLS {
				serviceName = "ssl/mountd"
			}
			host := sirius.Host{IP: "127.0.0.1", Ports: []sirius.Port{
				{Number: port, Protocol: tc.protocol, State: "open", ServiceName: serviceName},
				{Number: decoyPort, Protocol: "tcp", State: "open", ServiceName: "mountd"},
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
			if tc.wantMountVer > 0 && versSeen.Load() != tc.wantMountVer {
				t.Fatalf("wire mount version = %d, want %d", versSeen.Load(), tc.wantMountVer)
			}

			if tc.checkDirectVerdict {
				directArgs := map[string]any{
					"endpoint_ip":   "127.0.0.1",
					"endpoint_port": int64(selectedPort),
					"vantage_class": tc.vantage,
				}
				if tc.disallowWorld != nil {
					directArgs["disallow_world_export"] = *tc.disallowWorld
				}
				if tc.mountVersion != nil {
					directArgs["mount_version"] = int64(*tc.mountVersion)
				}
				res := evalNFSDirectVerdict(t, catalog, sdk.Target{
					Host: "127.0.0.1", IP: "127.0.0.1", Port: uint16(port),
					Protocol: tc.protocol, State: "open", TLS: tc.useTLS,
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
					if tc.wantReason != "" {
						dataMap, _ := res.Output.Data.(map[string]any)
						if dataMap["reason"] != tc.wantReason {
							t.Fatalf("direct reason = %#v, want %q", dataMap["reason"], tc.wantReason)
						}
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
			// Verify no export paths or client hostnames leaked anywhere.
			encodedStr := string(encoded)
			for _, forbidden := range []string{"secret-payroll-2026", "finance-backup", "bastion01.corp.local", "secret-users", "10.10.0.0/24"} {
				if strings.Contains(encodedStr, forbidden) {
					t.Fatalf("submission leaked sensitive export/client detail %q: %s", forbidden, encodedStr)
				}
			}
			if len(req.Host.Vulnerabilities) != len(tc.wantVIDs) {
				t.Fatalf("got %d vulns, want %d: %+v", len(req.Host.Vulnerabilities), len(tc.wantVIDs), req.Host.Vulnerabilities)
			}
			v := req.Host.Vulnerabilities[0]
			if v.VID != "SCRIBE-NFS-POLICY-WORLD-EXPORT" || v.Severity != "high" {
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
			if fm["condition_id"] != "SCRIBE-NFS-POLICY-WORLD-EXPORT" ||
				fm["export_count"] != tc.wantExportCount ||
				fm["world_export_count"] != tc.wantWorldCount ||
				fm["vantage_class"] != tc.vantage {
				t.Fatalf("unexpected finding_metadata: %#v", fm)
			}
		})
	}
}

func TestNFSPolicyFailClosed(t *testing.T) {
	ctx := context.Background()
	t.Setenv("SIRIUS_API_KEY", "fixture-key")
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	catalog := scribe.NewCatalog(os.Getenv("NFS_POLICY_REPO"), nil)
	if err := catalog.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()

	var dialCount atomic.Int32
	port, closeServer := startMockNFSTCPServer(t, func(conn net.Conn) {
		dialCount.Add(1)
		nfsTCPReplyHandler(0, []mockNFSExport{{dir: "/srv/open", groups: []string{"*"}}}, nil)(conn)
	})
	defer closeServer()

	kv := &fakeKVStore{data: map[string]string{"scan:nfs-fc": encodeTestScan(t, activeTestScan("nfs-fc", 1))}}
	submitted := make(chan SourcedHostRequest, 4)
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request SourcedHostRequest
		if err := json.NewDecoder(r.Body).Decode(&request); err == nil {
			submitted <- request
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer api.Close()

	logger := &nfsFixtureLogger{}
	manager := &ScanManager{
		ctx: ctx, currentScanID: "nfs-fc", apiBaseURL: api.URL, apiHTTPClient: api.Client(),
		scanUpdater: &ScanUpdater{kvStore: kv, keyed: true}, kvStore: kv, logger: logger,
		scribe: &scribeRuntime{catalog: catalog, runner: runner},
	}

	var profile Template
	raw := fmt.Appendf(nil, `{
		"id":"nfs-fc","name":"NFS fail closed","type":"custom",
		"enabled_scripts":["scribe:nfs-policy"],
		"scan_options":{"scan_types":["vulnerability"]},
		"scribe_policy_args":{"nfs-policy":{
			"endpoint_ip":"127.0.0.1","endpoint_port":%d,"vantage_class":"external"}}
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
		{Number: port, Protocol: "tcp", State: "open", ServiceName: "mountd"},
	}}
	reports := inventoryReportTally{}
	manager.forHostPorts("").runScribePhase(ctx, host.IP, host, nil, nil, &reports)

	summary := logger.lastScribeResult()
	if summary == nil {
		t.Fatal("expected scribe execution summary")
	}
	unsupported, _ := summary["unsupported_modules"].([]string)
	if !slices.Contains(unsupported, "nfs-policy") {
		t.Fatalf("expected nfs-policy in unsupported_modules, got %#v", unsupported)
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
		"id":"nfs-fc-forged","name":"NFS forged","type":"custom",
		"enabled_scripts":["scribe:nfs-policy"],
		"scan_options":{"scan_types":["vulnerability"]},
		"scribe_policy_args":{"nfs-policy":{
			"endpoint_ip":"127.0.0.1","endpoint_port":%d,"vantage_class":"external","forged_key":true}}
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
