package scan

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"reflect"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/SiriusScan/app-scanner/internal/scribe"
	"github.com/SiriusScan/go-api/sirius"
)

func TestDataServicePolicySavedProfile(t *testing.T) {
	ctx := context.Background()
	t.Setenv("SIRIUS_API_KEY", "fixture-key")
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	catalog := scribe.NewCatalog(os.Getenv("DATA_SERVICE_POLICY_REPO"), nil)
	if err := catalog.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()

	const (
		canaryDBName  = "canary_payroll_prod"
		canaryIdxName = "canary-audit-2026"
		canaryUUID    = "canary-uuid-1234-5678"
		canaryPath    = "/etc/redis/canary-secret.conf"
	)

	redisBody := fmt.Sprintf("# Server\r\nredis_version:7.2.4\r\nredis_mode:standalone\r\nos:Linux 6.8.0\r\ntcp_port:6379\r\nuptime_in_seconds:420\r\nconfig_file:%s\r\n", canaryPath)
	redisPositive := fmt.Sprintf("$%d\r\n%s\r\n", len(redisBody), redisBody)

	memcachedStatsReply := "STAT pid 1234\r\nSTAT uptime 900\r\nSTAT version 1.6.22\r\nSTAT curr_items 42\r\nSTAT total_items 100\r\nSTAT curr_connections 5\r\nSTAT cmd_get 10\r\nEND\r\n"

	mongoPositive := fmt.Sprintf(`{"databases":[{"name":%q,"sizeOnDisk":8388608,"empty":false},{"name":"local","sizeOnDisk":4096,"empty":false}],"totalSize":8392704,"ok":1}`, canaryDBName)
	elasticPositive := fmt.Sprintf(`[{"health":"green","status":"open","index":%q,"uuid":%q,"pri":"1","rep":"1"},{"health":"yellow","status":"open","index":"logs-2026","uuid":"uuid-2222","pri":"5","rep":"1"}]`, canaryIdxName, canaryUUID)
	couchPositive := fmt.Sprintf(`[%q,"_users"]`, canaryDBName)

	t.Run("http checks", func(t *testing.T) {
		for _, tc := range []struct {
			name        string
			check       string
			pathArg     string
			wantURI     string
			status      int
			contentType string
			headers     map[string]string
			body        string
			policyOff   bool
			wrongPort   bool
			forged      bool
			wantVID     string
			wantService string
			wantClass   string
			wantCount   float64
			hasPolicy   bool
		}{
			{
				name:        "mongo rest positive without leaking db names",
				check:       "mongo_rest",
				wantURI:     "/listDatabases",
				status:      http.StatusOK,
				contentType: "application/json;charset=utf-8",
				body:        mongoPositive,
				wantVID:     "SCRIBE-DATA-SERVICE-POLICY-MONGO-REST",
				wantService: "mongodb",
				wantClass:   "database_inventory",
				wantCount:   2,
			},
			{
				name:        "mongo rest disabled text negative",
				check:       "mongo_rest",
				wantURI:     "/listDatabases",
				status:      http.StatusOK,
				contentType: "text/plain",
				body:        "REST is not enabled.  use --rest to turn on.\n",
			},
			{
				name:        "elastic indices positive without leaking index names or uuids",
				check:       "elastic_indices",
				wantURI:     "/_cat/indices?format=json",
				status:      http.StatusOK,
				contentType: "application/json; charset=UTF-8",
				headers:     map[string]string{"X-Elastic-Product": "Elasticsearch"},
				body:        elasticPositive,
				wantVID:     "SCRIBE-DATA-SERVICE-POLICY-ELASTIC-INDICES",
				wantService: "elasticsearch",
				wantClass:   "index_inventory",
				wantCount:   2,
				hasPolicy:   true,
			},
			{
				name:        "elastic empty array negative",
				check:       "elastic_indices",
				wantURI:     "/_cat/indices?format=json",
				status:      http.StatusOK,
				contentType: "application/json",
				headers:     map[string]string{"X-Elastic-Product": "Elasticsearch"},
				body:        "[]",
				hasPolicy:   true,
			},
			{
				name:        "elastic non-matching schema negative",
				check:       "elastic_indices",
				wantURI:     "/_cat/indices?format=json",
				status:      http.StatusOK,
				contentType: "application/json",
				body:        `[{"name":"test","version":"8.0.0"}]`,
				hasPolicy:   true,
			},
			{
				name:        "elastic 401 unauthorized inconclusive",
				check:       "elastic_indices",
				wantURI:     "/_cat/indices?format=json",
				status:      http.StatusUnauthorized,
				contentType: "application/json",
				body:        `{"error":"unauthorized"}`,
				hasPolicy:   true,
			},
			{
				name:        "couchdb inventory positive without leaking db names",
				check:       "couchdb_inventory",
				wantURI:     "/_all_dbs",
				status:      http.StatusOK,
				contentType: "application/json",
				headers:     map[string]string{"Server": "CouchDB/3.3.3 (Erlang OTP/25)", "X-Couch-Request-Id": "abc123"},
				body:        couchPositive,
				wantVID:     "SCRIBE-DATA-SERVICE-POLICY-COUCHDB-INVENTORY",
				wantService: "couchdb",
				wantClass:   "database_inventory",
				wantCount:   2,
				hasPolicy:   true,
			},
			{
				name:        "couchdb missing attribution header negative",
				check:       "couchdb_inventory",
				wantURI:     "/_all_dbs",
				status:      http.StatusOK,
				contentType: "application/json",
				body:        couchPositive,
				hasPolicy:   true,
			},
			{
				name:        "couchdb policy off",
				check:       "couchdb_inventory",
				status:      http.StatusOK,
				contentType: "application/json",
				headers:     map[string]string{"Server": "CouchDB/3.3.3"},
				body:        couchPositive,
				policyOff:   true,
				hasPolicy:   true,
			},
			{
				name:        "inconclusive malformed json",
				check:       "mongo_rest",
				wantURI:     "/listDatabases",
				status:      http.StatusOK,
				contentType: "application/json",
				body:        `{"databases":[`,
			},
			{
				name:        "inconclusive truncated oversized body",
				check:       "couchdb_inventory",
				wantURI:     "/_all_dbs",
				status:      http.StatusOK,
				contentType: "application/json",
				headers:     map[string]string{"Server": "CouchDB/3.3.3"},
				body:        `["db"` + strings.Repeat(`,"extra_db_name_padding"`, 36000) + `]`,
				hasPolicy:   true,
			},
			{
				name:      "wrong endpoint",
				check:     "mongo_rest",
				wrongPort: true,
			},
			{
				name:      "forged profile evidence",
				check:     "elastic_indices",
				forged:    true,
				hasPolicy: true,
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

				var decoyHits atomic.Int32
				decoy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					decoyHits.Add(1)
					w.WriteHeader(http.StatusOK)
				}))
				defer decoy.Close()
				du, _ := url.Parse(decoy.URL)
				decoyPort, _ := strconv.Atoi(du.Port())

				kv := &fakeKVStore{data: map[string]string{"scan:data-svc": encodeTestScan(t, activeTestScan("data-svc", 1))}}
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
					ctx: ctx, currentScanID: "data-svc", apiBaseURL: api.URL, apiHTTPClient: api.Client(),
					scanUpdater: &ScanUpdater{kvStore: kv, keyed: true}, kvStore: kv, logger: &memoryScanLogger{},
					scribe: &scribeRuntime{catalog: catalog, runner: runner},
				}

				selectedPort := port
				if tc.wrongPort {
					selectedPort = 1
				}
				extra := fmt.Sprintf(`,"require_authentication":%t`, !tc.policyOff)
				if tc.hasPolicy {
					extra += `,"policy_id":"data-auth-policy","vantage_class":"internal"`
				}
				if tc.pathArg != "" {
					extra += fmt.Sprintf(`,"path":%q`, tc.pathArg)
				}
				if tc.forged {
					extra += `,"schema_match":true,"item_count":5`
				}

				var profile Template
				raw := fmt.Appendf(nil, `{
					"id":"data-svc","name":"Data service policy","type":"custom",
					"enabled_scripts":["scribe:data-service-policy"],
					"scan_options":{"scan_types":["vulnerability"]},
					"scribe_policy_args":{"data-service-policy":{
						"endpoint_ip":"127.0.0.1","endpoint_port":%d,"check":%q%s}}
				}`, selectedPort, tc.check, extra)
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
						t.Fatalf("forged evidence escaped admission: %v", err)
					}
					if hits.Load() != 0 {
						t.Fatalf("unexpected hit on forged profile")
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
				if decoyHits.Load() != 0 {
					t.Fatalf("decoy server hit unexpectedly")
				}
				if tc.wrongPort || tc.policyOff {
					if hits.Load() != 0 {
						t.Fatalf("expected 0 hits, got %d", hits.Load())
					}
				} else if hits.Load() != 1 {
					t.Fatalf("expected 1 hit, got %d", hits.Load())
				}

				if tc.wantVID == "" {
					if len(submitted) != 0 {
						t.Fatalf("unexpected submission: %+v", <-submitted)
					}
					return
				}
				if len(submitted) != 1 {
					t.Fatalf("got %d submissions, want one", len(submitted))
				}
				req := <-submitted
				encoded, _ := json.Marshal(req)
				for _, canary := range []string{canaryDBName, canaryIdxName, canaryUUID, "logs-2026", "_users"} {
					if strings.Contains(string(encoded), canary) {
						t.Fatalf("serialized submission leaked canary %q: %s", canary, encoded)
					}
				}
				record := req.Host.Vulnerabilities[0]
				if record.VID != tc.wantVID || record.Metadata["port"] != float64(port) || record.Metadata["protocol"] != "tcp" {
					t.Fatalf("unexpected finding: %+v", record)
				}
				want := map[string]any{
					"service":             tc.wantService,
					"resource_class":      tc.wantClass,
					"schema_match":        true,
					"credential_supplied": false,
					"item_count":          tc.wantCount,
				}
				if tc.hasPolicy {
					want["policy_id"] = "data-auth-policy"
					want["vantage_class"] = "internal"
					want["policy_match"] = true
				} else {
					want["observation_complete"] = true
				}
				if got := record.Metadata["finding_metadata"]; !reflect.DeepEqual(got, want) {
					t.Errorf("serialized metadata = %#v, want %#v", got, want)
				}
			})
		}
	})

	t.Run("wire checks", func(t *testing.T) {
		for _, tc := range []struct {
			name        string
			check       string
			proto       string
			wireReply   []byte
			wrongProto  bool
			policyOff   bool
			wantVID     string
			wantService string
			wantClass   string
			wantCount   float64
		}{
			{
				name:        "redis info positive without leaking config path",
				check:       "redis_info",
				proto:       "tcp",
				wireReply:   []byte(redisPositive),
				wantVID:     "SCRIBE-DATA-SERVICE-POLICY-REDIS-INFO",
				wantService: "redis",
				wantClass:   "server_info",
				wantCount:   6,
			},
			{
				name:      "redis noauth negative",
				check:     "redis_info",
				proto:     "tcp",
				wireReply: []byte("-NOAUTH Authentication required.\r\n"),
			},
			{
				name:      "redis truncated bulk string inconclusive",
				check:     "redis_info",
				proto:     "tcp",
				wireReply: []byte("$200\r\n# Server\r\nredis_version:7.2.4\r\n"),
			},
			{
				name:        "memcached stats positive",
				check:       "memcached_stats",
				proto:       "tcp",
				wireReply:   []byte(memcachedStatsReply),
				wantVID:     "SCRIBE-DATA-SERVICE-POLICY-MEMCACHED-STATS",
				wantService: "memcached",
				wantClass:   "server_stats",
				wantCount:   7,
			},
			{
				name:      "memcached error negative",
				check:     "memcached_stats",
				proto:     "tcp",
				wireReply: []byte("ERROR\r\n"),
			},
			{
				name:        "memcached udp positive",
				check:       "memcached_udp",
				proto:       "udp",
				wireReply:   []byte("\x00\x2a\x00\x00\x00\x01\x00\x00VERSION 1.6.22\r\n"),
				wantVID:     "SCRIBE-DATA-SERVICE-POLICY-MEMCACHED-UDP",
				wantService: "memcached",
				wantClass:   "udp_transport",
				wantCount:   1,
			},
			{
				name:      "memcached udp wrong request id negative",
				check:     "memcached_udp",
				proto:     "udp",
				wireReply: []byte("\x00\x99\x00\x00\x00\x01\x00\x00VERSION 1.6.22\r\n"),
			},
			{
				name:       "memcached udp over tcp skipped",
				check:      "memcached_udp",
				proto:      "tcp",
				wrongProto: true,
			},
			{
				name:      "memcached stats policy off",
				check:     "memcached_stats",
				proto:     "tcp",
				policyOff: true,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var port, decoyPort int
				var tcpL, tcpD *net.TCPListener
				var udpC, udpD *net.UDPConn
				var err error

				if tc.proto == "tcp" {
					tcpL, err = net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
					if err != nil {
						t.Fatal(err)
					}
					defer tcpL.Close()
					port = tcpL.Addr().(*net.TCPAddr).Port
					tcpD, err = net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
					if err != nil {
						t.Fatal(err)
					}
					defer tcpD.Close()
					decoyPort = tcpD.Addr().(*net.TCPAddr).Port
				} else {
					udpC, err = net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
					if err != nil {
						t.Fatal(err)
					}
					defer udpC.Close()
					port = udpC.LocalAddr().(*net.UDPAddr).Port
					udpD, err = net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
					if err != nil {
						t.Fatal(err)
					}
					defer udpD.Close()
					decoyPort = udpD.LocalAddr().(*net.UDPAddr).Port
				}

				kv := &fakeKVStore{data: map[string]string{"scan:data-wire": encodeTestScan(t, activeTestScan("data-wire", 1))}}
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
					ctx: ctx, currentScanID: "data-wire", apiBaseURL: api.URL, apiHTTPClient: api.Client(),
					scanUpdater: &ScanUpdater{kvStore: kv, keyed: true}, kvStore: kv, logger: &memoryScanLogger{},
					scribe: &scribeRuntime{catalog: catalog, runner: runner},
				}

				extra := ""
				if tc.check == "redis_info" {
					extra = fmt.Sprintf(`,"require_authentication":%t`, !tc.policyOff)
				} else {
					extra = fmt.Sprintf(`,"policy_id":"data-access-policy","vantage_class":"internal","restrict_access":%t`, !tc.policyOff)
				}
				var profile Template
				raw := fmt.Appendf(nil, `{
					"id":"data-wire","name":"Data wire policy","type":"custom",
					"enabled_scripts":["scribe:data-service-policy"],
					"scan_options":{"scan_types":["vulnerability"]},
					"scribe_policy_args":{"data-service-policy":{
						"endpoint_ip":"127.0.0.1","endpoint_port":%d,"check":%q%s}}
				}`, port, tc.check, extra)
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

				expectDial := !tc.wrongProto && !tc.policyOff
				served := make(chan error, 1)
				if expectDial {
					if tc.proto == "tcp" {
						_ = tcpL.SetDeadline(time.Now().Add(4 * time.Second))
						go func() {
							if tc.check == "redis_info" {
								served <- serveRedisFixture(tcpL, tc.wireReply)
							} else {
								served <- serveMemcachedTCPFixture(tcpL, tc.wireReply)
							}
						}()
					} else {
						_ = udpC.SetDeadline(time.Now().Add(4 * time.Second))
						go func() { served <- serveMemcachedUDPFixture(udpC, tc.wireReply) }()
					}
				}

				host := sirius.Host{IP: "127.0.0.1", Ports: []sirius.Port{
					{Number: port, Protocol: tc.proto, State: "open", ServiceName: tc.check},
					{Number: decoyPort, Protocol: tc.proto, State: "open", ServiceName: tc.check},
				}}
				reports := inventoryReportTally{}
				manager.forHostPorts("").runScribePhase(ctx, host.IP, host, nil, nil, &reports)
				if expectDial {
					if err := <-served; err != nil {
						t.Fatal(err)
					}
				}
				if tc.proto == "tcp" {
					assertDataTCPIdle(t, tcpL)
					assertDataTCPIdle(t, tcpD)
				} else {
					assertDataUDPIdle(t, udpC)
					assertDataUDPIdle(t, udpD)
				}

				if tc.wantVID == "" {
					if len(submitted) != 0 {
						t.Fatalf("unexpected submission: %+v", <-submitted)
					}
					return
				}
				if len(submitted) != 1 {
					t.Fatalf("got %d submissions, want one", len(submitted))
				}
				req := <-submitted
				encoded, _ := json.Marshal(req)
				if strings.Contains(string(encoded), canaryPath) {
					t.Fatalf("serialized submission leaked Redis config path: %s", encoded)
				}
				record := req.Host.Vulnerabilities[0]
				if record.VID != tc.wantVID || record.Metadata["port"] != float64(port) || record.Metadata["protocol"] != tc.proto {
					t.Fatalf("unexpected finding: %+v", record)
				}
				want := map[string]any{
					"service":             tc.wantService,
					"resource_class":      tc.wantClass,
					"schema_match":        true,
					"credential_supplied": false,
					"item_count":          tc.wantCount,
				}
				if tc.check == "redis_info" {
					want["observation_complete"] = true
				} else {
					want["policy_id"] = "data-access-policy"
					want["vantage_class"] = "internal"
					want["policy_match"] = true
				}
				if got := record.Metadata["finding_metadata"]; !reflect.DeepEqual(got, want) {
					t.Errorf("serialized metadata = %#v, want %#v", got, want)
				}
			})
		}
	})
}

func serveRedisFixture(listener *net.TCPListener, reply []byte) error {
	conn, err := listener.AcceptTCP()
	if err != nil {
		return err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(4 * time.Second)); err != nil {
		return err
	}
	wantInfo := "*2\r\n$4\r\nINFO\r\n$6\r\nserver\r\n"
	req := make([]byte, len(wantInfo))
	if _, err := io.ReadFull(conn, req); err != nil {
		return err
	}
	if string(req) != wantInfo {
		return fmt.Errorf("unexpected Redis command %q", req)
	}
	if _, err := conn.Write(reply); err != nil {
		return err
	}
	wantQuit := "*1\r\n$4\r\nQUIT\r\n"
	quitBuf := make([]byte, len(wantQuit))
	if _, err := io.ReadFull(conn, quitBuf); err != nil {
		return err
	}
	if string(quitBuf) != wantQuit {
		return fmt.Errorf("unexpected Redis QUIT %q", quitBuf)
	}
	if bytes.HasPrefix(reply, []byte("$")) {
		_, _ = io.WriteString(conn, "+OK\r\n")
	}
	return conn.CloseWrite()
}

func serveMemcachedTCPFixture(listener *net.TCPListener, reply []byte) error {
	conn, err := listener.AcceptTCP()
	if err != nil {
		return err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(4 * time.Second)); err != nil {
		return err
	}
	reader := bufio.NewReader(conn)
	cmd, err := reader.ReadString('\n')
	if err != nil {
		return err
	}
	if cmd != "stats\r\n" {
		return fmt.Errorf("unexpected memcached command %q", cmd)
	}
	if _, err := conn.Write(reply); err != nil {
		return err
	}
	if !bytes.HasSuffix(reply, []byte("END\r\n")) {
		return conn.CloseWrite()
	}
	quitCmd, err := reader.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, syscall.ECONNRESET) {
		return err
	}
	if quitCmd != "" && quitCmd != "quit\r\n" {
		return fmt.Errorf("unexpected memcached second command %q", quitCmd)
	}
	return conn.CloseWrite()
}

func serveMemcachedUDPFixture(conn *net.UDPConn, reply []byte) error {
	buf := make([]byte, 256)
	n, addr, err := conn.ReadFromUDP(buf)
	if err != nil {
		return err
	}
	want := []byte("\x00\x2a\x00\x00\x00\x01\x00\x00version\r\n")
	if !bytes.Equal(buf[:n], want) {
		return fmt.Errorf("unexpected UDP memcached request %x", buf[:n])
	}
	_, err = conn.WriteToUDP(reply, addr)
	return err
}

func assertDataTCPIdle(t *testing.T, listener *net.TCPListener) {
	t.Helper()
	_ = listener.SetDeadline(time.Now().Add(20 * time.Millisecond))
	conn, err := listener.AcceptTCP()
	if err == nil {
		conn.Close()
		t.Fatal("unexpected TCP connection")
	}
	if netErr, ok := err.(net.Error); !ok || !netErr.Timeout() {
		t.Fatal(err)
	}
}

func assertDataUDPIdle(t *testing.T, conn *net.UDPConn) {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
	var buf [64]byte
	n, _, err := conn.ReadFromUDP(buf[:])
	if err == nil {
		t.Fatalf("unexpected UDP datagram (%d bytes)", n)
	}
	if netErr, ok := err.(net.Error); !ok || !netErr.Timeout() {
		t.Fatal(err)
	}
}
