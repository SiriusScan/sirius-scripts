package scan

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"fmt"
	"math/big"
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

type httpExtrasFixtureLogger struct {
	memoryScanLogger
	mu      sync.Mutex
	results []map[string]any
}

func (l *httpExtrasFixtureLogger) LogToolExecution(_ string, _ string, _ string, _ time.Duration, _ bool, result map[string]any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.results = append(l.results, result)
}

func (l *httpExtrasFixtureLogger) lastScribeResult() map[string]any {
	l.mu.Lock()
	defer l.mu.Unlock()
	for i := len(l.results) - 1; i >= 0; i-- {
		if _, ok := l.results[i]["completed"]; ok {
			return l.results[i]
		}
	}
	return nil
}

func makeSelfSignedTLSConfig(t *testing.T) *tls.Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	return &tls.Config{Certificates: []tls.Certificate{cert}}
}

func startRawHTTPFixtureServer(t *testing.T, useTLS bool, handle func(conn net.Conn, reqLine string, headers map[string]string)) (int, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if useTLS {
		ln = tls.NewListener(ln, makeSelfSignedTLSConfig(t))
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
				r := bufio.NewReader(c)
				if !useTLS {
					if first, err := r.Peek(1); err != nil || (len(first) == 1 && first[0] == 0x16) {
						return
					}
				}
				reqLine, err := r.ReadString('\n')
				if err != nil {
					return
				}
				reqLine = strings.TrimRight(reqLine, "\r\n")
				hdrs := map[string]string{}
				for {
					line, err := r.ReadString('\n')
					if err != nil {
						return
					}
					line = strings.TrimRight(line, "\r\n")
					if line == "" {
						break
					}
					if k, v, ok := strings.Cut(line, ":"); ok {
						hdrs[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
					}
				}
				handle(c, reqLine, hdrs)
			}(conn)
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	return port, func() {
		_ = ln.Close()
		wg.Wait()
	}
}

func TestHTTPResponseExtrasSavedProfile(t *testing.T) {
	ctx := context.Background()
	t.Setenv("SIRIUS_API_KEY", "fixture-key")
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	catalog := scribe.NewCatalog(os.Getenv("HTTP_RESPONSE_EXTRAS_REPO"), nil)
	if err := catalog.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()

	const canaryToken = "CANARY_SECRET_SESSION_TOKEN_98765"

	boolPtr := func(v bool) *bool { return &v }

	type responseSpec struct {
		headResp  string
		getResp   string
		traceResp func(reqLine string, hdrs map[string]string) string
	}

	standard405Trace := func(string, map[string]string) string {
		return "HTTP/1.1 405 Method Not Allowed\r\nAllow: GET, HEAD, OPTIONS, TRACE\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
	}

	echoTrace11 := func(reqLine string, hdrs map[string]string) string {
		body := reqLine + "\r\nHost: " + hdrs["host"] + "\r\nX-Sirius-Trace-Check: " + hdrs["x-sirius-trace-check"] + "\r\nConnection: close\r\n\r\n"
		return fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: message/http\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
	}

	echoTrace10 := func(reqLine string, hdrs map[string]string) string {
		body := reqLine + "\r\nHost: " + hdrs["host"] + "\r\nX-Sirius-Trace-Check: " + hdrs["x-sirius-trace-check"] + "\r\n\r\n"
		return fmt.Sprintf("HTTP/1.0 200 OK\r\nContent-Type: message/http; charset=utf-8\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
	}

	echoTraceChunked := func(reqLine string, hdrs map[string]string) string {
		body := reqLine + "\r\nHost: " + hdrs["host"] + "\r\nX-Sirius-Trace-Check: " + hdrs["x-sirius-trace-check"] + "\r\n\r\n"
		return fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: message/http\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n%x\r\n%s\r\n0\r\n\r\n", len(body), body)
	}

	cleanHead := "HTTP/1.1 200 OK\r\nServer: nginx/1.26.0\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"

	for _, tc := range []struct {
		name              string
		useTLS            bool
		pathArg           string
		checkInternalIP   *bool
		checkTrace        *bool
		wrongPort         bool
		forged            bool
		spoofedPortFact   bool
		spec              responseSpec
		wantVIDs          []string
		wantHeaderName    string
		wantDisclosedIP   string
		wantOriginClass   string
		wantHeadCalls     int32
		wantGetCalls      int32
		wantTraceCalls    int32
		wantConditionIDs  map[string]string
		wantEvidenceClass map[string]string
	}{
		{
			name: "positive internal IP in Location via HEAD without leaking canary token",
			spec: responseSpec{
				headResp: fmt.Sprintf("HTTP/1.1 302 Found\r\nLocation: http://10.42.8.15:8080/internal/login?token=%s\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", canaryToken),
				traceResp: standard405Trace,
			},
			wantVIDs:        []string{"SCRIBE-HTTP-RESPONSE-EXTRAS-INTERNAL-IP"},
			wantHeaderName:  "location",
			wantDisclosedIP: "10.42.8.15",
			wantOriginClass: "http",
			wantHeadCalls:   1,
			wantGetCalls:    0,
			wantTraceCalls:  1,
			wantConditionIDs: map[string]string{
				"SCRIBE-HTTP-RESPONSE-EXTRAS-INTERNAL-IP": "SCRIBE-HTTP-RESPONSE-POLICY-INTERNAL-IP",
			},
			wantEvidenceClass: map[string]string{
				"SCRIBE-HTTP-RESPONSE-EXTRAS-INTERNAL-IP": "observed",
			},
		},
		{
			name: "positive internal IP in Via after HEAD 405 fallback to GET",
			spec: responseSpec{
				headResp:  "HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
				getResp:   "HTTP/1.1 200 OK\r\nVia: 1.1 192.168.10.25 (proxy)\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK",
				traceResp: standard405Trace,
			},
			wantVIDs:        []string{"SCRIBE-HTTP-RESPONSE-EXTRAS-INTERNAL-IP"},
			wantHeaderName:  "via",
			wantDisclosedIP: "192.168.10.25",
			wantOriginClass: "http",
			wantHeadCalls:   1,
			wantGetCalls:    1,
			wantTraceCalls:  1,
		},
		{
			name: "positive internal IP 172.16/12 in X-Backend-Server",
			spec: responseSpec{
				headResp:  "HTTP/1.1 200 OK\r\nX-Backend-Server: 172.16.4.20\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
				traceResp: standard405Trace,
			},
			checkTrace:      boolPtr(false),
			wantVIDs:        []string{"SCRIBE-HTTP-RESPONSE-EXTRAS-INTERNAL-IP"},
			wantHeaderName:  "x-backend-server",
			wantDisclosedIP: "172.16.4.20",
			wantOriginClass: "http",
			wantHeadCalls:   1,
			wantGetCalls:    0,
			wantTraceCalls:  0,
		},
		{
			name: "positive TRACE HTTP/1.1 200 message/http",
			spec: responseSpec{
				headResp:  cleanHead,
				traceResp: echoTrace11,
			},
			wantVIDs:        []string{"SCRIBE-HTTP-RESPONSE-EXTRAS-TRACE"},
			wantOriginClass: "http",
			wantHeadCalls:   1,
			wantGetCalls:    0,
			wantTraceCalls:  1,
			wantConditionIDs: map[string]string{
				"SCRIBE-HTTP-RESPONSE-EXTRAS-TRACE": "SCRIBE-HTTP-RESPONSE-POLICY-TRACE",
			},
			wantEvidenceClass: map[string]string{
				"SCRIBE-HTTP-RESPONSE-EXTRAS-TRACE": "observed",
			},
		},
		{
			name:    "positive TRACE HTTP/1.0 custom path",
			pathArg: "/api/health",
			spec: responseSpec{
				headResp:  cleanHead,
				traceResp: echoTrace10,
			},
			checkInternalIP: boolPtr(false),
			wantVIDs:        []string{"SCRIBE-HTTP-RESPONSE-EXTRAS-TRACE"},
			wantOriginClass: "http",
			wantHeadCalls:   0,
			wantGetCalls:    0,
			wantTraceCalls:  1,
		},
		{
			name: "positive TRACE chunked response",
			spec: responseSpec{
				headResp:  cleanHead,
				traceResp: echoTraceChunked,
			},
			checkInternalIP: boolPtr(false),
			wantVIDs:        []string{"SCRIBE-HTTP-RESPONSE-EXTRAS-TRACE"},
			wantOriginClass: "http",
			wantHeadCalls:   0,
			wantGetCalls:    0,
			wantTraceCalls:  1,
		},
		{
			name:   "positive both internal IP and TRACE over TLS",
			useTLS: true,
			spec: responseSpec{
				headResp:  "HTTP/1.1 200 OK\r\nX-Upstream: 10.20.30.40:8443\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
				traceResp: echoTrace11,
			},
			wantVIDs:        []string{"SCRIBE-HTTP-RESPONSE-EXTRAS-INTERNAL-IP", "SCRIBE-HTTP-RESPONSE-EXTRAS-TRACE"},
			wantHeaderName:  "x-upstream",
			wantDisclosedIP: "10.20.30.40",
			wantOriginClass: "https",
			wantHeadCalls:   1,
			wantGetCalls:    0,
			wantTraceCalls:  1,
		},
		{
			name: "negative non-RFC1918 IPs, version strings, and Allow: TRACE only",
			spec: responseSpec{
				headResp: "HTTP/1.1 302 Found\r\n" +
					"Server: Apache/10.1.2 (Unix) Custom/10.1.2.3\r\n" +
					"Location: http://203.0.113.10/login\r\n" +
					"Content-Location: http://169.254.169.254/latest\r\n" +
					"Via: 1.1 127.0.0.1, 1.1 172.15.0.1, 1.1 172.32.0.1, 1.1 10.1.2.3.4, 1.1 10.0.0.999\r\n" +
					"X-Custom-Debug: 10.99.88.77\r\n" +
					"Content-Length: 0\r\nConnection: close\r\n\r\n",
				traceResp: standard405Trace,
			},
			wantHeadCalls:  1,
			wantGetCalls:   0,
			wantTraceCalls: 1,
		},
		{
			name:    "negative client-supplied path IP echoed in Location",
			pathArg: "/redirect/10.5.6.7",
			spec: responseSpec{
				headResp:  "HTTP/1.1 301 Moved Permanently\r\nLocation: /redirect/10.5.6.7/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
				traceResp: standard405Trace,
			},
			wantHeadCalls:  1,
			wantGetCalls:   0,
			wantTraceCalls: 1,
		},
		{
			name: "negative TRACE 501 and 403",
			spec: responseSpec{
				headResp: cleanHead,
				traceResp: func(string, map[string]string) string {
					return "HTTP/1.1 501 Not Implemented\r\nAllow: TRACE\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
				},
			},
			wantHeadCalls:  1,
			wantGetCalls:   0,
			wantTraceCalls: 1,
		},
		{
			name: "negative TRACE 200 with wrong Content-Type text/html",
			spec: responseSpec{
				headResp: cleanHead,
				traceResp: func(reqLine string, hdrs map[string]string) string {
					body := reqLine + "\r\nX-Sirius-Trace-Check: " + hdrs["x-sirius-trace-check"] + "\r\n"
					return fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
				},
			},
			wantHeadCalls:  1,
			wantGetCalls:   0,
			wantTraceCalls: 1,
		},
		{
			name: "negative TRACE 200 message/http missing probe header",
			spec: responseSpec{
				headResp: cleanHead,
				traceResp: func(reqLine string, _ map[string]string) string {
					body := reqLine + "\r\nHost: 127.0.0.1\r\n\r\n"
					return fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: message/http\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
				},
			},
			wantHeadCalls:  1,
			wantGetCalls:   0,
			wantTraceCalls: 1,
		},
		{
			name: "negative TRACE 200 message/http wrong echoed path",
			spec: responseSpec{
				headResp: cleanHead,
				traceResp: func(_ string, hdrs map[string]string) string {
					body := "TRACE /different HTTP/1.1\r\nX-Sirius-Trace-Check: " + hdrs["x-sirius-trace-check"] + "\r\n\r\n"
					return fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: message/http\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
				},
			},
			wantHeadCalls:  1,
			wantGetCalls:   0,
			wantTraceCalls: 1,
		},
		{
			name:            "negative spoofed PortFact ignored on clean server",
			spoofedPortFact: true,
			spec: responseSpec{
				headResp:  cleanHead,
				traceResp: standard405Trace,
			},
			wantHeadCalls:  1,
			wantGetCalls:   0,
			wantTraceCalls: 1,
		},
		{
			name:            "inconclusive both checks disabled makes zero dials",
			checkInternalIP: boolPtr(false),
			checkTrace:      boolPtr(false),
			spec: responseSpec{
				headResp:  cleanHead,
				traceResp: echoTrace11,
			},
			wantHeadCalls:  0,
			wantGetCalls:   0,
			wantTraceCalls: 0,
		},
		{
			name: "inconclusive non-HTTP garbage response",
			spec: responseSpec{
				headResp: "NOT_HTTP_GARBAGE\r\n\r\n",
				getResp:  "NOT_HTTP_GARBAGE\r\n\r\n",
				traceResp: func(string, map[string]string) string {
					return "NOT_HTTP_GARBAGE\r\n\r\n"
				},
			},
			wantHeadCalls:  1,
			wantGetCalls:   1,
			wantTraceCalls: 1,
		},
		{
			name:      "wrong endpoint port skipped with zero dials",
			wrongPort: true,
			spec: responseSpec{
				headResp:  cleanHead,
				traceResp: echoTrace11,
			},
			wantHeadCalls:  0,
			wantGetCalls:   0,
			wantTraceCalls: 0,
		},
		{
			name:   "forged undeclared policy arg rejected at admission",
			forged: true,
			spec: responseSpec{
				headResp:  cleanHead,
				traceResp: echoTrace11,
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var headCalls, getCalls, traceCalls atomic.Int32
			port, closeServer := startRawHTTPFixtureServer(t, tc.useTLS, func(conn net.Conn, reqLine string, hdrs map[string]string) {
				switch {
				case strings.HasPrefix(reqLine, "HEAD "):
					headCalls.Add(1)
					_, _ = conn.Write([]byte(tc.spec.headResp))
				case strings.HasPrefix(reqLine, "GET "):
					getCalls.Add(1)
					_, _ = conn.Write([]byte(tc.spec.getResp))
				case strings.HasPrefix(reqLine, "TRACE "):
					traceCalls.Add(1)
					_, _ = conn.Write([]byte(tc.spec.traceResp(reqLine, hdrs)))
				default:
					_, _ = conn.Write([]byte("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
				}
			})
			defer closeServer()

			var decoyHits atomic.Int32
			decoyPort, closeDecoy := startRawHTTPFixtureServer(t, false, func(conn net.Conn, _ string, _ map[string]string) {
				decoyHits.Add(1)
				_, _ = conn.Write([]byte(cleanHead))
			})
			defer closeDecoy()

			kv := &fakeKVStore{data: map[string]string{"scan:http-extras": encodeTestScan(t, activeTestScan("http-extras", 1))}}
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

			logger := &httpExtrasFixtureLogger{}
			manager := &ScanManager{
				ctx: ctx, currentScanID: "http-extras", apiBaseURL: api.URL, apiHTTPClient: api.Client(),
				scanUpdater: &ScanUpdater{kvStore: kv, keyed: true}, kvStore: kv, logger: logger,
				scribe: &scribeRuntime{catalog: catalog, runner: runner},
			}

			selectedPort := port
			if tc.wrongPort {
				selectedPort = 1
			}
			extra := ""
			if tc.pathArg != "" {
				extra += fmt.Sprintf(`,"path":%q`, tc.pathArg)
			}
			if tc.checkInternalIP != nil {
				extra += fmt.Sprintf(`,"check_internal_ip":%t`, *tc.checkInternalIP)
			}
			if tc.checkTrace != nil {
				extra += fmt.Sprintf(`,"check_trace":%t`, *tc.checkTrace)
			}
			if tc.forged {
				extra += `,"disclosed_ip":"10.0.0.5"`
			}

			var profile Template
			raw := fmt.Appendf(nil, `{
				"id":"http-extras","name":"HTTP response extras","type":"custom",
				"enabled_scripts":["scribe:http-response-extras"],
				"scan_options":{"scan_types":["vulnerability"]},
				"scribe_policy_args":{"http-response-extras":{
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
				if headCalls.Load() != 0 || getCalls.Load() != 0 || traceCalls.Load() != 0 {
					t.Fatalf("forged profile dialed target: head=%d get=%d trace=%d", headCalls.Load(), getCalls.Load(), traceCalls.Load())
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			manager.scribeSelection = plan.scribeSelection
			manager.scribePolicyArgs = plan.scribePolicyArgs

			serviceName := "http"
			if tc.useTLS {
				serviceName = "https"
			}
			targetPort := sirius.Port{Number: port, Protocol: "tcp", State: "open", ServiceName: serviceName}
			if tc.spoofedPortFact {
				targetPort.ServiceProduct = "Apache 10.0.0.5 TRACE"
				targetPort.ServiceVersion = "10.1.2.3"
			}
			host := sirius.Host{IP: "127.0.0.1", Ports: []sirius.Port{
				targetPort,
				{Number: decoyPort, Protocol: "tcp", State: "open", ServiceName: "http"},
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
			if headCalls.Load() != tc.wantHeadCalls || getCalls.Load() != tc.wantGetCalls || traceCalls.Load() != tc.wantTraceCalls {
				t.Fatalf("call counts head=%d get=%d trace=%d, want head=%d get=%d trace=%d",
					headCalls.Load(), getCalls.Load(), traceCalls.Load(),
					tc.wantHeadCalls, tc.wantGetCalls, tc.wantTraceCalls)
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
			if strings.Contains(string(encoded), canaryToken) || strings.Contains(string(encoded), "/internal/login") {
				t.Fatalf("serialized submission leaked sensitive header token/path: %s", encoded)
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
				if v.Severity != "low" {
					t.Errorf("%s severity = %q, want low", v.VID, v.Severity)
				}
				if v.Metadata["port"] != float64(port) || v.Metadata["protocol"] != "tcp" || v.Metadata["verdict"] != "vulnerable" {
					t.Errorf("%s unexpected endpoint/verdict metadata: %#v", v.VID, v.Metadata)
				}
				dataBytes, err := json.Marshal(v.Metadata["data"])
				if err != nil {
					t.Fatal(err)
				}
				if len(dataBytes) >= 4096 || !utf8.Valid(dataBytes) {
					t.Errorf("%s data size=%d validUTF8=%v (want < 4096 and valid UTF-8)", v.VID, len(dataBytes), utf8.Valid(dataBytes))
				}
				fm, _ := v.Metadata["finding_metadata"].(map[string]any)
				if tc.wantOriginClass != "" && fm["origin_class"] != tc.wantOriginClass {
					t.Errorf("%s origin_class = %#v, want %q", v.VID, fm["origin_class"], tc.wantOriginClass)
				}
				if wantCond, ok := tc.wantConditionIDs[v.VID]; ok && fm["condition_id"] != wantCond {
					t.Errorf("%s condition_id = %#v, want %q", v.VID, fm["condition_id"], wantCond)
				}
				if wantClass, ok := tc.wantEvidenceClass[v.VID]; ok && fm["evidence_class"] != wantClass {
					t.Errorf("%s evidence_class = %#v, want %q", v.VID, fm["evidence_class"], wantClass)
				}
				if v.VID == "SCRIBE-HTTP-RESPONSE-EXTRAS-INTERNAL-IP" {
					if tc.wantHeaderName != "" && fm["header_name"] != tc.wantHeaderName {
						t.Errorf("header_name = %#v, want %q", fm["header_name"], tc.wantHeaderName)
					}
					if fm["address_scope"] != "rfc1918" {
						t.Errorf("address_scope = %#v, want rfc1918", fm["address_scope"])
					}
					if tc.wantDisclosedIP != "" && fm["disclosed_ip"] != tc.wantDisclosedIP {
						t.Errorf("disclosed_ip = %#v, want %q", fm["disclosed_ip"], tc.wantDisclosedIP)
					}
				}
				if v.VID == "SCRIBE-HTTP-RESPONSE-EXTRAS-TRACE" {
					if fm["content_type"] != "message/http" || fm["probe_header_echoed"] != true {
						t.Errorf("trace finding_metadata = %#v", fm)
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
