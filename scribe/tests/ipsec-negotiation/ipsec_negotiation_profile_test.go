package scan

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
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
)

type ipsecNegFixtureLogger struct {
	memoryScanLogger
	mu      sync.Mutex
	results []map[string]any
}

func (l *ipsecNegFixtureLogger) LogToolExecution(_ string, _ string, _ string, _ time.Duration, _ bool, result map[string]any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.results = append(l.results, result)
}

func (l *ipsecNegFixtureLogger) lastScribeResult() map[string]any {
	l.mu.Lock()
	defer l.mu.Unlock()
	for i := len(l.results) - 1; i >= 0; i-- {
		if _, ok := l.results[i]["completed"]; ok {
			return l.results[i]
		}
	}
	return nil
}

type ipsecNegProposal struct {
	encrID  uint16
	dhGroup uint16
	hashID  uint16
}

func ipsecNegAppendTV(dst []byte, attrType, attrVal uint16) []byte {
	var attr [4]byte
	binary.BigEndian.PutUint16(attr[0:2], 0x8000|(attrType&0x7fff))
	binary.BigEndian.PutUint16(attr[2:4], attrVal)
	return append(dst, attr[:]...)
}

func ipsecNegParseRequest(pkt []byte) (initCookie []byte, prop ipsecNegProposal, ok bool) {
	if len(pkt) < 28+12+8+8 {
		return nil, prop, false
	}
	initCookie = append([]byte(nil), pkt[0:8]...)
	if pkt[16] != 1 || pkt[17] != 0x10 || pkt[18] != 2 {
		return initCookie, prop, false
	}
	saLen := int(binary.BigEndian.Uint16(pkt[28+2 : 28+4]))
	if saLen < 12 || 28+saLen > len(pkt) {
		return initCookie, prop, false
	}
	saBody := pkt[28+4 : 28+saLen]
	if len(saBody) < 16 {
		return initCookie, prop, false
	}
	propOff := 8
	propLen := int(binary.BigEndian.Uint16(saBody[propOff+2 : propOff+4]))
	if propLen < 8 || propOff+propLen > len(saBody) {
		return initCookie, prop, false
	}
	spiSize := int(saBody[propOff+6])
	transOff := propOff + 8 + spiSize
	if transOff+8 > propOff+propLen {
		return initCookie, prop, false
	}
	transLen := int(binary.BigEndian.Uint16(saBody[transOff+2 : transOff+4]))
	if transLen < 8 || transOff+transLen > propOff+propLen {
		return initCookie, prop, false
	}
	attrs := saBody[transOff+8 : transOff+transLen]
	for off := 0; off+4 <= len(attrs); {
		afAndType := binary.BigEndian.Uint16(attrs[off : off+2])
		isTV := (afAndType & 0x8000) != 0
		attrType := afAndType & 0x7fff
		valOrLen := binary.BigEndian.Uint16(attrs[off+2 : off+4])
		if isTV {
			switch attrType {
			case 1:
				prop.encrID = valOrLen
			case 2:
				prop.hashID = valOrLen
			case 4:
				prop.dhGroup = valOrLen
			}
			off += 4
		} else {
			off += 4 + int(valOrLen)
		}
	}
	return initCookie, prop, prop.encrID != 0 && prop.dhGroup != 0
}

func ipsecNegBuildMainModeAccept(initCookie []byte, encrID, hashID, dhGroup uint16) []byte {
	attrs := make([]byte, 0, 28)
	attrs = ipsecNegAppendTV(attrs, 1, encrID)
	if encrID == 7 {
		attrs = ipsecNegAppendTV(attrs, 14, 128)
	}
	if hashID == 0 {
		hashID = 2
	}
	attrs = ipsecNegAppendTV(attrs, 2, hashID)
	attrs = ipsecNegAppendTV(attrs, 3, 1)
	attrs = ipsecNegAppendTV(attrs, 4, dhGroup)
	attrs = ipsecNegAppendTV(attrs, 11, 1)
	attrs = ipsecNegAppendTV(attrs, 12, 28800)

	transform := make([]byte, 8+len(attrs))
	binary.BigEndian.PutUint16(transform[2:4], uint16(len(transform)))
	transform[4] = 1
	transform[5] = 1
	copy(transform[8:], attrs)

	proposal := make([]byte, 8+len(transform))
	binary.BigEndian.PutUint16(proposal[2:4], uint16(len(proposal)))
	proposal[4] = 1
	proposal[5] = 1
	proposal[7] = 1
	copy(proposal[8:], transform)

	sa := make([]byte, 12+len(proposal))
	binary.BigEndian.PutUint16(sa[2:4], uint16(len(sa)))
	binary.BigEndian.PutUint32(sa[4:8], 1)
	binary.BigEndian.PutUint32(sa[8:12], 1)
	copy(sa[12:], proposal)

	pkt := make([]byte, 28+len(sa))
	copy(pkt[0:8], initCookie)
	copy(pkt[8:16], []byte{0xde, 0xad, 0xbe, 0xef, 0x10, 0x20, 0x30, 0x40})
	pkt[16] = 1
	pkt[17] = 0x10
	pkt[18] = 2
	binary.BigEndian.PutUint32(pkt[24:28], uint32(len(pkt)))
	copy(pkt[28:], sa)
	return pkt
}

func ipsecNegBuildV1Notify(initCookie []byte, notifyType uint16) []byte {
	notify := make([]byte, 12)
	binary.BigEndian.PutUint16(notify[2:4], uint16(len(notify)))
	binary.BigEndian.PutUint32(notify[4:8], 1)
	notify[8] = 1
	binary.BigEndian.PutUint16(notify[10:12], notifyType)

	pkt := make([]byte, 28+len(notify))
	copy(pkt[0:8], initCookie)
	copy(pkt[8:16], []byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88})
	pkt[16] = 11
	pkt[17] = 0x10
	pkt[18] = 5
	binary.BigEndian.PutUint32(pkt[24:28], uint32(len(pkt)))
	copy(pkt[28:], notify)
	return pkt
}

func ipsecNegBuildV2Reject(initCookie []byte, notifyType uint16) []byte {
	notify := make([]byte, 8)
	binary.BigEndian.PutUint16(notify[2:4], uint16(len(notify)))
	binary.BigEndian.PutUint16(notify[6:8], notifyType)

	pkt := make([]byte, 28+len(notify))
	copy(pkt[0:8], initCookie)
	pkt[16] = 41
	pkt[17] = 0x20
	pkt[18] = 34
	pkt[19] = 0x20
	binary.BigEndian.PutUint32(pkt[24:28], uint32(len(pkt)))
	copy(pkt[28:], notify)
	return pkt
}

func startMockIPsecUDPServer(t *testing.T, handler func(req []byte) []byte) (int, *atomic.Int32, func()) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen UDP: %v", err)
	}
	var hits atomic.Int32
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 4096)
		for {
			n, peer, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			hits.Add(1)
			if handler != nil {
				if reply := handler(append([]byte(nil), buf[:n]...)); len(reply) > 0 {
					_, _ = pc.WriteTo(reply, peer)
				}
			}
		}
	}()
	port := pc.LocalAddr().(*net.UDPAddr).Port
	return port, &hits, func() {
		_ = pc.Close()
		<-done
	}
}

func ipsecNegAcceptSetHandler(accepted [][2]uint16) func([]byte) []byte {
	return func(req []byte) []byte {
		cookie, prop, ok := ipsecNegParseRequest(req)
		if !ok {
			return nil
		}
		for _, pair := range accepted {
			if pair[0] == prop.encrID && pair[1] == prop.dhGroup {
				return ipsecNegBuildMainModeAccept(cookie, prop.encrID, prop.hashID, prop.dhGroup)
			}
		}
		return ipsecNegBuildV1Notify(cookie, 14)
	}
}

func TestIPsecNegotiationSavedProfile(t *testing.T) {
	ctx := context.Background()
	t.Setenv("SIRIUS_API_KEY", "fixture-key")
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	catalog := scribe.NewCatalog(os.Getenv("IPSEC_NEGOTIATION_REPO"), nil)
	if err := catalog.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()

	boolPtr := func(v bool) *bool { return &v }

	for _, tc := range []struct {
		name           string
		protocol       string
		serviceName    string
		disallowIKEv1  *bool
		policyID       string
		vantageClass   string
		wrongPort      bool
		forged         bool
		handler        func([]byte) []byte
		wantVIDs       []string
		wantSeverities map[string]string
		wantMinHits    int32
		wantMaxHits    int32
	}{
		{
			name:          "positive all four findings DES+MODP1+MODP2+IKEv1 policy",
			disallowIKEv1: boolPtr(true),
			policyID:      "corp-ikev2-only",
			vantageClass:  "external",
			handler: ipsecNegAcceptSetHandler([][2]uint16{
				{7, 14}, // AES128 + MODP14
				{1, 1},  // DES + MODP1
				{5, 2},  // 3DES + MODP2
			}),
			wantVIDs: []string{
				"SCRIBE-IPSEC-NEGOTIATION-IKEV1",
				"SCRIBE-IPSEC-NEGOTIATION-MAIN-DES",
				"SCRIBE-IPSEC-NEGOTIATION-MODP1",
				"SCRIBE-IPSEC-NEGOTIATION-MODP2",
			},
			wantSeverities: map[string]string{
				"SCRIBE-IPSEC-NEGOTIATION-IKEV1":    "medium",
				"SCRIBE-IPSEC-NEGOTIATION-MAIN-DES": "high",
				"SCRIBE-IPSEC-NEGOTIATION-MODP1":    "high",
				"SCRIBE-IPSEC-NEGOTIATION-MODP2":    "medium",
			},
			wantMinHits: 3,
			wantMaxHits: 3,
		},
		{
			name: "positive isolated DES with MODP14 via conditional probe 4",
			handler: ipsecNegAcceptSetHandler([][2]uint16{
				{7, 14}, // AES128 + MODP14
				{1, 14}, // DES + MODP14 (rejects MODP1)
			}),
			wantVIDs: []string{"SCRIBE-IPSEC-NEGOTIATION-MAIN-DES"},
			wantSeverities: map[string]string{
				"SCRIBE-IPSEC-NEGOTIATION-MAIN-DES": "high",
			},
			wantMinHits: 5,
			wantMaxHits: 5,
		},
		{
			name: "positive isolated MODP1 with AES128 via conditional probe 5",
			handler: ipsecNegAcceptSetHandler([][2]uint16{
				{7, 14}, // AES128 + MODP14
				{7, 1},  // AES128 + MODP1 (rejects DES)
			}),
			wantVIDs: []string{"SCRIBE-IPSEC-NEGOTIATION-MODP1"},
			wantSeverities: map[string]string{
				"SCRIBE-IPSEC-NEGOTIATION-MODP1": "high",
			},
			wantMinHits: 5,
			wantMaxHits: 5,
		},
		{
			name:          "positive 3DES+MODP2 only with IKEv1 policy",
			disallowIKEv1: boolPtr(true),
			policyID:      "edge-vpn",
			vantageClass:  "internal",
			handler: ipsecNegAcceptSetHandler([][2]uint16{
				{5, 2}, // 3DES + MODP2 only
			}),
			wantVIDs: []string{
				"SCRIBE-IPSEC-NEGOTIATION-IKEV1",
				"SCRIBE-IPSEC-NEGOTIATION-MODP2",
			},
			wantSeverities: map[string]string{
				"SCRIBE-IPSEC-NEGOTIATION-IKEV1": "medium",
				"SCRIBE-IPSEC-NEGOTIATION-MODP2": "medium",
			},
			wantMinHits: 5,
			wantMaxHits: 5,
		},
		{
			name:          "positive strong IKEv1 AES128+MODP14 violates disallow_ikev1 policy",
			disallowIKEv1: boolPtr(true),
			policyID:      "no-ikev1",
			vantageClass:  "loopback",
			handler: ipsecNegAcceptSetHandler([][2]uint16{
				{7, 14},
			}),
			wantVIDs: []string{"SCRIBE-IPSEC-NEGOTIATION-IKEV1"},
			wantSeverities: map[string]string{
				"SCRIBE-IPSEC-NEGOTIATION-IKEV1": "medium",
			},
			wantMinHits: 5,
			wantMaxHits: 5,
		},
		{
			name: "negative strong IKEv1 AES128+MODP14 without disallow_ikev1 is clean",
			handler: ipsecNegAcceptSetHandler([][2]uint16{
				{7, 14},
			}),
			wantMinHits: 5,
			wantMaxHits: 5,
		},
		{
			name:          "inconclusive disallow_ikev1 without policy_id/vantage_class suppresses IKEV1 finding",
			disallowIKEv1: boolPtr(true),
			handler: ipsecNegAcceptSetHandler([][2]uint16{
				{7, 14},
			}),
			wantMinHits: 5,
			wantMaxHits: 5,
		},
		{
			name:          "negative IKEv2-only responder with INVALID_MAJOR_VERSION stops after 1 probe",
			disallowIKEv1: boolPtr(true),
			policyID:      "corp-ikev2-only",
			vantageClass:  "external",
			handler: func(req []byte) []byte {
				if len(req) < 28 {
					return nil
				}
				return ipsecNegBuildV2Reject(req[0:8], 5)
			},
			wantMinHits: 1,
			wantMaxHits: 1,
		},
		{
			name:          "negative IKEv1 Notify-reject responder rejects all proposals cleanly",
			disallowIKEv1: boolPtr(true),
			policyID:      "corp-ikev2-only",
			vantageClass:  "external",
			handler:       ipsecNegAcceptSetHandler(nil),
			wantMinHits:   5,
			wantMaxHits:   5,
		},
		{
			name: "inconclusive cookie mismatch bails immediately after 1 probe",
			handler: func(req []byte) []byte {
				if len(req) < 28 {
					return nil
				}
				wrong := []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
				if string(req[0:8]) == string(wrong) {
					wrong[0] = 0xaa
				}
				return ipsecNegBuildMainModeAccept(wrong, 1, 2, 1)
			},
			wantMinHits: 1,
			wantMaxHits: 1,
		},
		{
			name: "inconclusive silent UDP timeout bails immediately after 1 probe",
			handler: func(_ []byte) []byte {
				return nil
			},
			wantMinHits: 1,
			wantMaxHits: 1,
		},
		{
			name:        "negative TLS-flagged UDP port skipped with zero hits",
			serviceName: "ssl/isakmp",
			handler:     ipsecNegAcceptSetHandler([][2]uint16{{1, 1}}),
			wantMinHits: 0,
			wantMaxHits: 0,
		},
		{
			name:        "negative TCP target skipped with zero hits",
			protocol:    "tcp",
			handler:     ipsecNegAcceptSetHandler([][2]uint16{{1, 1}}),
			wantMinHits: 0,
			wantMaxHits: 0,
		},
		{
			name:        "wrong endpoint port skipped with zero hits",
			wrongPort:   true,
			handler:     ipsecNegAcceptSetHandler([][2]uint16{{1, 1}}),
			wantMinHits: 0,
			wantMaxHits: 0,
		},
		{
			name:    "forged undeclared policy arg rejected at admission",
			forged:  true,
			handler: ipsecNegAcceptSetHandler([][2]uint16{{1, 1}}),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			port, hits, closeServer := startMockIPsecUDPServer(t, tc.handler)
			defer closeServer()

			decoyPort, decoyHits, closeDecoy := startMockIPsecUDPServer(t, ipsecNegAcceptSetHandler([][2]uint16{{1, 1}, {5, 2}, {7, 14}}))
			defer closeDecoy()

			kv := &fakeKVStore{data: map[string]string{"scan:ipsec-neg": encodeTestScan(t, activeTestScan("ipsec-neg", 1))}}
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

			logger := &ipsecNegFixtureLogger{}
			manager := &ScanManager{
				ctx: ctx, currentScanID: "ipsec-neg", apiBaseURL: api.URL, apiHTTPClient: api.Client(),
				scanUpdater: &ScanUpdater{kvStore: kv, keyed: true}, kvStore: kv, logger: logger,
				scribe: &scribeRuntime{catalog: catalog, runner: runner},
			}

			selectedPort := port
			if tc.wrongPort {
				selectedPort = 1
			}
			extra := ""
			if tc.disallowIKEv1 != nil {
				extra += fmt.Sprintf(`,"disallow_ikev1":%t`, *tc.disallowIKEv1)
			}
			if tc.policyID != "" {
				extra += fmt.Sprintf(`,"policy_id":%q`, tc.policyID)
			}
			if tc.vantageClass != "" {
				extra += fmt.Sprintf(`,"vantage_class":%q`, tc.vantageClass)
			}
			if tc.forged {
				extra += `,"selected_encr_id":1`
			}

			var profile Template
			raw := fmt.Appendf(nil, `{
				"id":"ipsec-neg","name":"IPsec negotiation","type":"custom",
				"enabled_scripts":["scribe:ipsec-negotiation"],
				"scan_options":{"scan_types":["vulnerability"]},
				"scribe_policy_args":{"ipsec-negotiation":{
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
				if hits.Load() != 0 {
					t.Fatalf("forged profile probed target %d times", hits.Load())
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			manager.scribeSelection = plan.scribeSelection
			manager.scribePolicyArgs = plan.scribePolicyArgs

			proto := tc.protocol
			if proto == "" {
				proto = "udp"
			}
			svc := tc.serviceName
			if svc == "" {
				svc = "isakmp"
			}
			host := sirius.Host{IP: "127.0.0.1", Ports: []sirius.Port{
				{Number: port, Protocol: proto, State: "open", ServiceName: svc},
				{Number: decoyPort, Protocol: "udp", State: "open", ServiceName: "isakmp"},
			}}
			reports := inventoryReportTally{}
			manager.forHostPorts("").runScribePhase(ctx, host.IP, host, nil, nil, &reports)

			if summary := logger.lastScribeResult(); summary != nil {
				if failed, _ := summary["failed"].(int); failed != 0 {
					t.Fatalf("scribe reported %d failures: %#v", failed, summary)
				}
			}
			if decoyHits.Load() != 0 {
				t.Fatalf("decoy UDP server received %d unexpected packets", decoyHits.Load())
			}
			if got := hits.Load(); got < tc.wantMinHits || got > tc.wantMaxHits {
				t.Fatalf("UDP probe count = %d, want [%d..%d]", got, tc.wantMinHits, tc.wantMaxHits)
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
			if req.Source.Name != "scribe" || req.Host.IP != host.IP || len(req.Host.Ports) != 0 {
				t.Fatalf("unexpected sourced submission: %+v", req)
			}
			if len(req.Host.Vulnerabilities) != len(tc.wantVIDs) {
				t.Fatalf("got %d vulnerabilities, want %d: %+v", len(req.Host.Vulnerabilities), len(tc.wantVIDs), req.Host.Vulnerabilities)
			}

			gotVIDs := make([]string, 0, len(req.Host.Vulnerabilities))
			for _, v := range req.Host.Vulnerabilities {
				gotVIDs = append(gotVIDs, v.VID)
				if v.Metadata["port"] != float64(port) || v.Metadata["protocol"] != "udp" || v.Metadata["verdict"] != "vulnerable" {
					t.Errorf("%s unexpected endpoint/verdict metadata: %#v", v.VID, v.Metadata)
				}
				if wantSev, ok := tc.wantSeverities[v.VID]; ok && v.Severity != wantSev {
					t.Errorf("%s severity = %q, want %q", v.VID, v.Severity, wantSev)
				}
				dataBytes, err := json.Marshal(v.Metadata["data"])
				if err != nil {
					t.Fatal(err)
				}
				if len(dataBytes) >= 4096 || !utf8.Valid(dataBytes) {
					t.Errorf("%s data size=%d validUTF8=%v (want < 4096 and valid UTF-8)", v.VID, len(dataBytes), utf8.Valid(dataBytes))
				}
				fm, _ := v.Metadata["finding_metadata"].(map[string]any)
				if fm["condition_id"] != v.VID {
					t.Errorf("%s finding_metadata.condition_id = %#v, want %q", v.VID, fm["condition_id"], v.VID)
				}
				if fm["ike_version"] != "IKEv1" || fm["observation_complete"] != true {
					t.Errorf("%s unexpected finding_metadata: %#v", v.VID, fm)
				}
				if v.VID == "SCRIBE-IPSEC-NEGOTIATION-IKEV1" {
					if fm["evidence_class"] != "policy" || fm["policy_id"] != tc.policyID || fm["vantage_class"] != tc.vantageClass || fm["policy_match"] != true {
						t.Errorf("IKEV1 policy metadata = %#v", fm)
					}
				}
			}
			slices.Sort(gotVIDs)
			wantSorted := append([]string(nil), tc.wantVIDs...)
			slices.Sort(wantSorted)
			if !slices.Equal(gotVIDs, wantSorted) {
				t.Fatalf("got VIDs %v, want %v", gotVIDs, wantSorted)
			}
		})
	}
}

func TestIPsecNegotiationFailClosed(t *testing.T) {
	ctx := context.Background()
	t.Setenv("SIRIUS_API_KEY", "fixture-key")
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	catalog := scribe.NewCatalog(os.Getenv("IPSEC_NEGOTIATION_REPO"), nil)
	if err := catalog.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()

	port, hits, closeServer := startMockIPsecUDPServer(t, ipsecNegAcceptSetHandler([][2]uint16{
		{7, 14}, {1, 1}, {5, 2},
	}))
	defer closeServer()

	kv := &fakeKVStore{data: map[string]string{"scan:ipsec-fc": encodeTestScan(t, activeTestScan("ipsec-fc", 1))}}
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

	logger := &ipsecNegFixtureLogger{}
	manager := &ScanManager{
		ctx: ctx, currentScanID: "ipsec-fc", apiBaseURL: api.URL, apiHTTPClient: api.Client(),
		scanUpdater: &ScanUpdater{kvStore: kv, keyed: true}, kvStore: kv, logger: logger,
		scribe: &scribeRuntime{catalog: catalog, runner: runner},
	}

	var profile Template
	raw := fmt.Appendf(nil, `{
		"id":"ipsec-fc","name":"IPsec fail-closed","type":"custom",
		"enabled_scripts":["scribe:ipsec-negotiation"],
		"scan_options":{"scan_types":["vulnerability"]},
		"scribe_policy_args":{"ipsec-negotiation":{
			"endpoint_ip":"127.0.0.1","endpoint_port":%d,
			"disallow_ikev1":true,"policy_id":"corp-ikev2-only","vantage_class":"external"}}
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
		{Number: port, Protocol: "udp", State: "open", ServiceName: "isakmp"},
	}}
	reports := inventoryReportTally{}
	manager.forHostPorts("").runScribePhase(ctx, host.IP, host, nil, nil, &reports)

	summary := logger.lastScribeResult()
	if summary == nil {
		t.Fatalf("expected scribe tool execution summary")
	}
	unsupported, _ := summary["unsupported_modules"].([]string)
	if !slices.Contains(unsupported, "ipsec-negotiation") {
		t.Fatalf("expected ipsec-negotiation in unsupported_modules, got %#v", summary)
	}
	failed, _ := summary["failed"].(int)
	completed, _ := summary["completed"].(int)
	records, _ := summary["records"].(int)
	failures, _ := summary["failures"].([]string)
	if records != 0 {
		t.Fatalf("fail-closed run emitted %d records: %#v", records, summary)
	}
	if failed == 1 && completed == 0 {
		joined := strings.Join(failures, "\n")
		if !strings.Contains(joined, `capability "ipsec.ike_probe" denied`) {
			t.Fatalf("expected capability denied failure, got %#v", summary)
		}
	} else if failed != 0 || completed != 1 {
		t.Fatalf("unexpected fail-closed summary: %#v", summary)
	}
	if len(submitted) != 0 {
		t.Fatalf("fail-closed run submitted unexpected findings: %+v", <-submitted)
	}
	if hits.Load() != 0 {
		t.Fatalf("fail-closed run sent %d unexpected UDP packets", hits.Load())
	}
}
