package scan

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/SiriusScan/app-scanner/internal/scribe"
	sdk "github.com/SiriusScan/scribe"
)

const (
	binaryWireDebugID = "debug-protocol-policy"
	binaryWireOTID    = "ot-clinical-exposure-policy"
	binaryWireHost    = "127.0.0.1"
	binaryWireCanary  = "PrivateWireFixture-"
	dicomCanaryUID    = "2.25.112233445566778899001122334455667788"
)

const (
	modbusArgs = `,"unit_id":1`
	dicomArgs  = `,"calling_aet":"ECHOSCU","called_aet":"ANY-SCP"`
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
		"amqp-negotiation",
		"amqp-server-properties",
		"certificate-chain",
		"cleartext-services",
		"cve-2026-142748",
		"data-service-policy",
		"database-transport",
		"debug-protocol-policy",
		"directory-policy",
		"dns-policy",
		"dtls-negotiation",
		"email-domain-policy",
		"file-service-policy",
		"ftp-capabilities",
		"http-app-release",
		"http-auth-policy",
		"http-container-release",
		"http-content-exposure",
		"http-cookie-policy",
		"http-cross-domain",
		"http-proxy-policy",
		"http-response-extras",
		"http-response-policy",
		"http-runtime-release",
		"http-server-release",
		"ipsec-negotiation",
		"mail-capabilities",
		"management-read-policy",
		"mqtt-policy",
		"mysql-greeting",
		"nfs-policy",
		"ntp-control",
		"ot-clinical-exposure-policy",
		"published-server-info",
		"rdp-negotiation",
		"rfb-security",
		"service-exposure",
		"smb-negotiate",
		"ssh-algorithms",
		"tds-prelogin-build",
		"tls-negotiation",
		"virtualization-public-build",
		"web-origin-policy",
		"web-published-release",
		"xmpp-stream-policy",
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
		// Retired zero-finding inventory.
		"nbstat", "nbns-interfaces", "vuze-dht-info", "dns-service-discovery", "lexmark-config",
		"broadcast-bjnp-discover", "coap-resources", "ubiquiti-discovery", "db2-das-info",
		// Raw observations superseded by the two policy modules.
		"jdwp-version", "wdb-version", "ajp-auth", "modbus-discover", "hartip-info", "dicom-ping",
		// Standalone release modules folded into the Wave 3 canonical modules.
		"cms-release", "http-middleware-release", "mysql-server-release", "nginx-lighttpd-release",
		"php-release", "redis-mongo-release", "tomcat-release",
		// Retired standalone affected-release review modules (SIRIUS-REVIEW removed).
		"atlassian-release", "ats-squid-release", "ftp-greeting", "jenkins-release",
		"smtp-greeting", "ssh-identification",
		// Standalone IDs folded or dropped in Batch 4 and DNS VID alignment.
		"dane-smtp-policy", "dns-policy-exposure", "dns-zone-integrity", "ipp-jobs-policy",
		"ldap-anon-search", "ntp-mdns-exposure", "smb1-negotiate",
		// Legacy affected-release modules from excluded PRs #65–#70.
		"bind-dns-release", "enterprise-web-release", "gitlab-release", "splunk-release",
		"vcenter-release", "websphere-release", "zimbra-connect-release",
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
			t.Fatalf("excluded module %q is still present in catalog", removed)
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

	t.Logf("verified %d published core catalog modules (0 defaults, 0 excluded IDs present, 0 dropped at admission)", len(plan.scribeSelection))

	resolver := manager.scribeResolver()
	t.Run("binary_wire_policy_args_admission", func(t *testing.T) {
		for _, tc := range []struct {
			name, module, check, extraArgs, wantErr string
			unselected                              bool
		}{
			{name: "jdwp", module: binaryWireDebugID, check: "jdwp"},
			{name: "wdb", module: binaryWireDebugID, check: "wdb"},
			{name: "ajp", module: binaryWireDebugID, check: "ajp"},
			{name: "modbus", module: binaryWireOTID, check: "modbus", extraArgs: modbusArgs},
			{name: "hartip", module: binaryWireOTID, check: "hartip"},
			{name: "dicom", module: binaryWireOTID, check: "dicom", extraArgs: dicomArgs},
			{name: "forged_policy_match", module: binaryWireDebugID, check: "jdwp", extraArgs: `,"policy_match":true`, wantErr: "undeclared policy argument"},
			{name: "invalid_check", module: binaryWireDebugID, check: "nbstat", wantErr: "invalid value"},
			{name: "forged_observation_complete", module: binaryWireOTID, check: "hartip", extraArgs: `,"observation_complete":true`, wantErr: "undeclared policy argument"},
			{name: "unit_id_zero", module: binaryWireOTID, check: "modbus", extraArgs: `,"unit_id":0`, wantErr: "invalid value"},
			{name: "unit_id_above_max", module: binaryWireOTID, check: "modbus", extraArgs: `,"unit_id":247`, wantErr: "invalid value"},
			{name: "unit_id_fractional", module: binaryWireOTID, check: "modbus", extraArgs: `,"unit_id":1.5`, wantErr: "invalid value"},
			{name: "invalid_calling_aet", module: binaryWireOTID, check: "dicom", extraArgs: `,"calling_aet":"HAS SPACE","called_aet":"ANY-SCP"`, wantErr: "invalid value"},
			{name: "unselected_module", module: binaryWireDebugID, check: "jdwp", unselected: true, wantErr: "selected catalog module"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				plan, err := resolveBinaryWireProfile(t, resolver, tc.module, tc.check, tc.extraArgs, 12345, !tc.unselected)
				if tc.wantErr != "" {
					if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
						t.Fatalf("admission error = %v; want %q", err, tc.wantErr)
					}
					return
				}
				if err != nil || len(plan.scribePolicyArgs[tc.module]) == 0 {
					t.Fatalf("saved profile was not admitted with policy args: %v (args=%v)", err, plan.scribePolicyArgs)
				}
			})
		}
	})

	t.Run("binary_wire_hex_transport_roundtrip", func(t *testing.T) {
		if !binaryWireHexSupported(t) {
			port, finish := startBinaryWireTCP(t, serveBinaryWireJDWP)
			plan, facts := admitBinaryWireFixture(t, resolver, binaryWireDebugID, "jdwp", "", "tcp", port)
			records, summary, err := runner.RunForHost(t.Context(), facts, scribe.Selection{IDs: plan.scribeSelection, PolicyArgs: plan.scribePolicyArgs})
			if err != nil || len(records) != 0 || summary.Completed != 1 {
				t.Fatalf("baseline JDWP did not fail closed: records=%v summary=%+v err=%v", records, summary, err)
			}
			if err := finish(); !errors.Is(err, net.ErrClosed) {
				t.Fatalf("baseline JDWP unexpectedly reached the TCP fixture (fixture result: %v)", err)
			}
			t.Log("baseline app-scanner lacks hex transport; live binary-wire roundtrip requires Thread 2 scribe >= v1.141.0")
			return
		}

		for _, tc := range []struct {
			name, module, check, extraArgs, vid string
			serveTCP                            func(net.Conn) error
		}{
			{"jdwp", binaryWireDebugID, "jdwp", "", "SCRIBE-DEBUG-PROTOCOL-POLICY-JDWP-EXPOSED", serveBinaryWireJDWP},
			{"wdb", binaryWireDebugID, "wdb", "", "SCRIBE-DEBUG-PROTOCOL-POLICY-WDB-EXPOSED", nil},
			{"ajp_200", binaryWireDebugID, "ajp", "", "SCRIBE-DEBUG-PROTOCOL-POLICY-AJP-UNAUTH-ACCESS", binaryWireAJP(200)},
			{"ajp_401_basic", binaryWireDebugID, "ajp", "", "SCRIBE-DEBUG-PROTOCOL-POLICY-AJP-CLEARTEXT-AUTH", binaryWireAJP(401)},
			{"modbus", binaryWireOTID, "modbus", modbusArgs, "SCRIBE-OT-CLINICAL-EXPOSURE-POLICY-MODBUS-MEI-EXPOSED", serveBinaryWireModbus},
			{"hartip", binaryWireOTID, "hartip", "", "SCRIBE-OT-CLINICAL-EXPOSURE-POLICY-HARTIP-EXPOSED", serveBinaryWireHART},
			{"dicom", binaryWireOTID, "dicom", dicomArgs, "SCRIBE-OT-CLINICAL-EXPOSURE-POLICY-DICOM-UNAUTH-ASSOCIATE", serveBinaryWireDICOM},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var port int
				var finish func() error
				protocol := "tcp"
				if tc.serveTCP != nil {
					port, finish = startBinaryWireTCP(t, tc.serveTCP)
				} else {
					protocol = "udp"
					port, finish = startBinaryWireWDB(t)
				}
				plan, facts := admitBinaryWireFixture(t, resolver, tc.module, tc.check, tc.extraArgs, protocol, port)
				records, summary, err := runner.RunForHost(t.Context(), facts, scribe.Selection{IDs: plan.scribeSelection, PolicyArgs: plan.scribePolicyArgs})
				if fixtureErr := finish(); fixtureErr != nil {
					t.Errorf("loopback fixture: %v", fixtureErr)
				}
				if err != nil || summary.Completed != 1 || len(records) != 1 || records[0].VID != tc.vid {
					t.Fatalf("want exactly one mapped %s: records=%+v summary=%+v err=%v", tc.vid, records, summary, err)
				}
				payload, err := json.Marshal(records)
				if err != nil {
					t.Fatal(err)
				}
				data := strings.ToLower(string(payload))
				for _, canary := range []string{binaryWireCanary, dicomCanaryUID, "ECHOSCU", "ANY-SCP"} {
					if strings.Contains(data, strings.ToLower(canary)) || strings.Contains(data, hex.EncodeToString([]byte(canary))) {
						t.Fatalf("canary %q leaked in mapped JSON: %s", canary, payload)
					}
				}
				t.Logf("mapped %s with no canary leakage", records[0].VID)
			})
		}
	})
}

func resolveBinaryWireProfile(t *testing.T, resolver scribeSelectionResolver, module, check, extraArgs string, port int, selected bool) (admittedScanPlan, error) {
	t.Helper()
	enabled := "scribe:" + module
	if !selected {
		enabled = "scribe:" + binaryWireOTID
	}
	var profile Template
	saved := fmt.Sprintf(`{
		"id":"binary-wire-fixture", "type":"custom", "enabled_scripts":[%q],
		"scan_options":{"scan_types":["vulnerability"]},
		"scribe_policy_args":{%q:{"endpoint_ip":%q,"endpoint_port":%d,"check":%q,
			"policy_id":"fixture.binary-wire","vantage_class":"loopback","disallow_exposure":true%s}}
	}`, enabled, module, binaryWireHost, port, check, extraArgs)
	if err := json.Unmarshal([]byte(saved), &profile); err != nil {
		t.Fatalf("decode saved profile: %v", err)
	}
	return resolveScanPlanWithModules(t.Context(), ScanOptions{TemplateID: profile.ID},
		func(context.Context, string) (*Template, error) { return &profile, nil }, resolver, nil)
}

func admitBinaryWireFixture(t *testing.T, resolver scribeSelectionResolver, module, check, extraArgs, protocol string, port int) (admittedScanPlan, scribe.HostFacts) {
	t.Helper()
	plan, err := resolveBinaryWireProfile(t, resolver, module, check, extraArgs, port, true)
	if err != nil || !slices.Equal(plan.scribeSelection, []string{module}) || len(plan.scribePolicyArgs[module]) == 0 {
		t.Fatalf("admit loopback profile: selection=%v args=%v err=%v", plan.scribeSelection, plan.scribePolicyArgs, err)
	}
	return plan, scribe.HostFacts{IP: binaryWireHost, Ports: []scribe.PortFact{{Port: port, Protocol: protocol, State: "open"}}}
}

func binaryWireHexSupported(t *testing.T) bool {
	t.Helper()
	port, finish := startBinaryWireTCP(t, func(conn net.Conn) error {
		return binaryWireStep(conn, "\xaa", "\xab")
	})
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	result, err := scribe.TCPExchange(ctx, sdk.Target{Host: binaryWireHost, IP: binaryWireHost, Port: uint16(port), Protocol: "tcp", State: "open"},
		[]any{"aa", int64(1), map[string]any{"encoding": "hex"}})
	fixtureErr := finish()
	if err != nil && strings.Contains(err.Error(), "accepts a payload and optional byte count") && errors.Is(fixtureErr, net.ErrClosed) {
		return false
	}
	reply, ok := result.(map[string]any)
	if err != nil || fixtureErr != nil || !ok || reply["data_hex"] != "ab" || reply["data"] != nil {
		t.Fatalf("hex transport probe: reply=%v exchange error=%v fixture error=%v", result, err, fixtureErr)
	}
	return true
}

// Closing the listener unblocks unused baseline fixtures. Joining the goroutine
// keeps fixture errors deterministic and makes cleanup safe on subtest failure.
func startBinaryWireFixture(t *testing.T, listener io.Closer, serve func() error) func() error {
	t.Helper()
	done := make(chan struct{})
	var serveErr error
	go func() {
		defer close(done)
		serveErr = serve()
	}()
	finish := func() error {
		_ = listener.Close()
		<-done
		return serveErr
	}
	t.Cleanup(func() { _ = finish() })
	return finish
}

func startBinaryWireTCP(t *testing.T, serve func(net.Conn) error) (int, func() error) {
	t.Helper()
	listener, err := net.Listen("tcp4", binaryWireHost+":0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	return port, startBinaryWireFixture(t, listener, func() error {
		conn, err := listener.Accept()
		if err != nil {
			return err
		}
		defer conn.Close()
		if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
			return err
		}
		return serve(conn)
	})
}

func binaryWireStep(conn net.Conn, request, reply string) error {
	got := make([]byte, len(request))
	if _, err := io.ReadFull(conn, got); err != nil {
		return err
	}
	if string(got) != request {
		return fmt.Errorf("request = %x; want %x", got, request)
	}
	_, err := io.WriteString(conn, reply)
	return err
}

func serveBinaryWireJDWP(conn net.Conn) error {
	const handshake = "JDWP-Handshake"
	if err := binaryWireStep(conn, handshake, handshake); err != nil {
		return err
	}
	jdwpString := func(s string) string { return string(binary.BigEndian.AppendUint32(nil, uint32(len(s)))) + s }
	body := jdwpString(binaryWireCanary+"description") + "\x00\x00\x00\x11\x00\x00\x00\x02" +
		jdwpString(binaryWireCanary+"version") + jdwpString(binaryWireCanary+"vm")
	reply := string(binary.BigEndian.AppendUint32(nil, uint32(11+len(body)))) + "\x00\x00\x00\x01\x80\x00\x00" + body
	return binaryWireStep(conn, "\x00\x00\x00\x0b\x00\x00\x00\x01\x00\x01\x01", reply)
}

func startBinaryWireWDB(t *testing.T) (int, func() error) {
	t.Helper()
	listener, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	port := listener.LocalAddr().(*net.UDPAddr).Port
	return port, startBinaryWireFixture(t, listener, func() error {
		var packet [4096]byte
		n, peer, err := listener.ReadFromUDP(packet[:])
		if err != nil {
			return err
		}
		const request = "53524955000000000000000255555555000000010000000100000000000000000000000000000000ffff55120000003c00000001000000020000000000000000"
		if hex.EncodeToString(packet[:n]) != request {
			return fmt.Errorf("unexpected WDB connect request %x", packet[:n])
		}
		var reply []byte
		// RPC reply/accepted, NULL verifier, success, then WDB wrapper.
		for _, word := range []uint32{0x53524955, 1, 0, 0, 0, 0, 60, 1, 0} {
			reply = binary.BigEndian.AppendUint32(reply, word)
		}
		const version = binaryWireCanary + "agent\x00"
		reply = binary.BigEndian.AppendUint32(reply, uint32(len(version)))
		reply = append(reply, version...)
		reply = append(reply, make([]byte, (4-len(version)%4)%4)...)
		_, err = listener.WriteToUDP(reply, peer)
		return err
	})
}

func binaryWireAJP(status uint16) func(net.Conn) error {
	ajpString := func(s string) string { return string(binary.BigEndian.AppendUint16(nil, uint16(len(s)))) + s + "\x00" }
	frame := func(s string) string { return "AB" + string(binary.BigEndian.AppendUint16(nil, uint16(len(s)))) + s }
	headers := "\x04" + string(binary.BigEndian.AppendUint16(nil, status))
	const cookie = "\xa0\x07"
	if status == 401 {
		headers += ajpString("Unauthorized") + "\x00\x02\xa0\x0b" + ajpString(`Basic realm="`+binaryWireCanary+`realm"`)
	} else {
		headers += ajpString("OK") + "\x00\x01"
	}
	headers += cookie + ajpString("JSESSIONID="+binaryWireCanary+"cookie")
	reply := frame(headers) + frame("\x03"+ajpString(binaryWireCanary+"body")) + frame("\x05\x01")
	return func(conn net.Conn) error {
		port := uint16(conn.LocalAddr().(*net.TCPAddr).Port)
		body := "\x02\x02" + ajpString("HTTP/1.1") + ajpString("/") + ajpString(binaryWireHost) + "\xff\xff" + ajpString(binaryWireHost) +
			string(binary.BigEndian.AppendUint16(nil, port)) + "\x00\x00\x01\xa0\x0b" + ajpString(binaryWireHost) + "\xff"
		request := "\x12\x34" + string(binary.BigEndian.AppendUint16(nil, uint16(len(body)))) + body
		return binaryWireStep(conn, request, reply)
	}
}

func serveBinaryWireModbus(conn net.Conn) error {
	const value = binaryWireCanary + "vendor"
	payload := "\x01\x2b\x0e\x01\x01\x00\x00\x01\x00" + string([]byte{byte(len(value))}) + value
	reply := "\x00\x00\x00\x00" + string(binary.BigEndian.AppendUint16(nil, uint16(len(payload)))) + payload
	return binaryWireStep(conn, "\x00\x00\x00\x00\x00\x05\x01\x2b\x0e\x01\x00", reply)
}

func serveBinaryWireHART(conn net.Conn) error {
	const session = "\x00\x00\x01\x00\x0d\x01\x00\x00\x4e\x20"
	if err := binaryWireStep(conn, "\x01\x00\x00"+session, "\x01\x01\x00"+session); err != nil {
		return err
	}
	const device = "\x00\x00\xfe\xb0\x13\x05\x07\x45\x58\x03\x00\xdd\x4e\xe3\x05\x05\x00\x0c\x00\xb1\xc2\xb1\xc2\x01" + binaryWireCanary + "hart"
	frame := "\x06\x80\x00" + string([]byte{byte(len(device))}) + device
	var checksum byte
	for i := range len(frame) {
		checksum ^= frame[i]
	}
	reply := "\x01\x01\x03\x00\x00\x02" + string(binary.BigEndian.AppendUint16(nil, uint16(9+len(frame)))) + frame + string([]byte{checksum})
	return binaryWireStep(conn, "\x01\x00\x03\x00\x00\x02\x00\x0d\x02\x80\x00\x00\x82", reply)
}

func serveBinaryWireDICOM(conn net.Conn) error {
	// Read the whole association request before sending the accept PDU.
	var header [6]byte
	if _, err := io.ReadFull(conn, header[:]); err != nil {
		return err
	}
	if size := binary.BigEndian.Uint32(header[2:]); header[0] != 1 || size < 68 || size > 4096 {
		return fmt.Errorf("invalid DICOM association request header: %x", header)
	}
	body := make([]byte, binary.BigEndian.Uint32(header[2:]))
	if _, err := io.ReadFull(conn, body); err != nil {
		return err
	}
	if string(body[4:36]) != fmt.Sprintf("%-16s%-16s", "ANY-SCP", "ECHOSCU") {
		return fmt.Errorf("unexpected DICOM AE titles: %q", body[4:36])
	}
	userInfo := "\x52\x00" + string(binary.BigEndian.AppendUint16(nil, uint16(len(dicomCanaryUID)))) + dicomCanaryUID
	accept := string(body[:68]) + "\x50\x00" + string(binary.BigEndian.AppendUint16(nil, uint16(len(userInfo)))) + userInfo
	_, err := io.WriteString(conn, "\x02\x00"+string(binary.BigEndian.AppendUint32(nil, uint32(len(accept))))+accept)
	return err
}
