package scribe

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	sdk "github.com/SiriusScan/scribe"
	"github.com/SiriusScan/scribe/runtime/lua54"
)

func makeCertIntaddrLeaf(t *testing.T, subject, issuer pkix.Name) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal("generate fixture key")
	}
	now := time.Now()
	template := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      subject,
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     now.Add(time.Hour),
		IPAddresses:  []net.IP{net.IPv4(10, 210, 38, 1)},
	}
	parent := x509.Certificate{Subject: issuer}
	der, err := x509.CreateCertificate(rand.Reader, &template, &parent, &key.PublicKey, key)
	if err != nil {
		t.Fatal("generate fixture leaf")
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func TestCertIntaddrProductionHead(t *testing.T) {
	source, err := os.ReadFile(os.Getenv("CERT_INTADDR_MODULE"))
	if err != nil {
		t.Fatal("read composed ssl-cert-intaddr module")
	}
	clean := pkix.Name{CommonName: "fixture-name.invalid"}
	oid := asn1.ObjectIdentifier{1, 2, 3, 4}
	cases := []struct {
		name                                string
		tls                                 bool
		subject, issuer                     pkix.Name
		reason, subjectStatus, issuerStatus string
		subjectCount, issuerCount           int
	}{
		{
			name: "private_names_on_loopback", tls: true,
			subject: pkix.Name{CommonName: "10.210.38.1", Organization: []string{"10.210.38.1", "172.16.38.2"}},
			issuer:  pkix.Name{CommonName: "192.168.38.3", OrganizationalUnit: []string{"172.31.255.255"}},
			reason:  "leaf_name_rfc1918_observed", subjectStatus: "complete", issuerStatus: "complete", subjectCount: 3, issuerCount: 2,
		},
		{
			name: "lookalikes_and_private_san", tls: true, issuer: clean,
			subject: pkix.Name{
				CommonName: "fixture-name.invalid",
				Organization: []string{
					`fixture-name\,CN=10.210.38.1+OU="172.16.38.2"`,
					`fixture-name+CN=10.210.38.1`, `fixture-name",CN=10.210.38.1`,
					`fixture-name\`, "host-10.210.38.1.invalid", "https://10.210.38.1/", "/172.16.38.2",
					"010.210.38.1", "10.021.38.1", "10.210.38.01", "10.256.38.1", "10.210.38",
					"10.210.38.1.", "10.210.38.1 ", " 10.210.38.1", "172.15.38.1", "172.32.38.1",
					"192.169.38.1", "127.0.0.1", "100.64.38.1", "169.254.38.1", "198.51.100.1",
				},
				ExtraNames: []pkix.AttributeTypeAndValue{{Type: oid, Value: "192.168.38.3"}, {Type: oid, Value: 1}},
			},
			reason: "leaf_name_rfc1918_absent", subjectStatus: "complete", issuerStatus: "complete",
		},
		{
			name: "escaped_value_then_real_attribute", tls: true, issuer: clean,
			subject: pkix.Name{CommonName: "10.210.38.1", Organization: []string{`fixture-name",CN=192.168.38.3+OU=172.16.38.2\`}},
			reason:  "leaf_name_rfc1918_observed", subjectStatus: "complete", issuerStatus: "complete", subjectCount: 1,
		},
		{
			name: "plaintext_with_decoy_headers", issuer: clean,
			reason: "leaf_names_incomplete", subjectStatus: "unavailable", issuerStatus: "unavailable", subjectCount: -1, issuerCount: -1,
		},
		{
			name: "name_at_byte_limit", tls: true, issuer: clean,
			subject: pkix.Name{CommonName: strings.Repeat("é", 1020) + "x", Organization: []string{"x"}},
			reason:  "leaf_name_rfc1918_absent", subjectStatus: "complete", issuerStatus: "complete",
		},
		{
			name: "oversized_name_cannot_be_negative", tls: true, issuer: clean,
			subject: pkix.Name{CommonName: "10.210.38.1", Organization: []string{strings.Repeat("é", 1016)}},
			reason:  "leaf_names_incomplete", subjectStatus: "oversized", issuerStatus: "complete", subjectCount: -1,
		},
		{
			name: "malformed_name_cannot_be_negative", tls: true, issuer: clean,
			subject: pkix.Name{CommonName: "fixture-name\x00"},
			reason:  "leaf_names_incomplete", subjectStatus: "unparseable", issuerStatus: "complete", subjectCount: -1,
		},
		{
			name: "complete_issuer_survives_malformed_subject", tls: true,
			subject: pkix.Name{CommonName: "10.210.38.1", Organization: []string{"fixture-name\x00"}},
			issuer:  pkix.Name{CommonName: "192.168.38.3"},
			reason:  "leaf_name_rfc1918_observed", subjectStatus: "unparseable", issuerStatus: "complete", subjectCount: -1, issuerCount: 1,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var requests, connections atomic.Int32
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				if r.Method != http.MethodHead || r.RequestURI != "/" || (r.TLS != nil) != tc.tls {
					t.Error("unexpected wire request")
				}
				for key := range r.Header {
					switch key {
					case "User-Agent", "Accept-Encoding", "Connection":
					default:
						t.Error("unexpected wire header")
					}
				}
				w.Header().Set("Location", "https://10.210.38.1/fixture-redirect")
				w.Header().Set("X-Certificate-Subject", "CN=10.210.38.1")
				w.Header().Set("X-Certificate-Issuer", "CN=192.168.38.3")
				w.Header().Set("Set-Cookie", "fixture-cookie=secret")
				w.WriteHeader(http.StatusFound)
			}))
			server.Config.ErrorLog = log.New(io.Discard, "", 0)
			server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
				if state == http.StateNew {
					connections.Add(1)
				}
			}
			if tc.tls {
				server.TLS = &tls.Config{Certificates: []tls.Certificate{makeCertIntaddrLeaf(t, tc.subject, tc.issuer)}}
				server.StartTLS()
			} else {
				server.Start()
			}
			defer server.Close()

			client, err := NewHTTPClient(HTTPOptions{Timeout: 2 * time.Second})
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			rt, err := lua54.NewNative(lua54.Options{
				Functions: map[string]sdk.Function{CapHTTPHead: client.Head},
			})
			if err != nil {
				t.Fatal(err)
			}
			addr := server.Listener.Addr().(*net.TCPAddr)
			task := sdk.Task{
				Script: sdk.Script{ID: "ssl-cert-intaddr", Dialect: sdk.Sirius, Source: source},
				Target: sdk.Target{
					Host: "fixture-target.invalid", IP: addr.IP.String(), Port: uint16(addr.Port),
					Protocol: "tcp", TLS: tc.tls, State: "open",
				},
				Capabilities: []string{CapHTTPHead},
			}
			output, err := rt.Execute(context.Background(), task)
			if err != nil {
				t.Fatal(err)
			}
			if requests.Load() != 1 || connections.Load() != 1 {
				t.Fatalf("requests=%d connections=%d, want one each", requests.Load(), connections.Load())
			}
			if output.Skipped || output.Verdict != sdk.Unknown || len(output.Findings) != 0 {
				t.Fatal("expected a completed observation with unknown verdict and zero findings")
			}
			encoded, err := json.Marshal(output)
			if err != nil {
				t.Fatal("encode observation")
			}
			for _, secret := range []string{"10.210.38.1", "192.168.38.3", "172.16.38.2", "172.31.255.255",
				"fixture-name", "fixture-cookie", "fixture-target", "CN=", "https://", "127.0.0.1"} {
				if strings.Contains(string(encoded), secret) {
					t.Fatal("observation disclosed fixture data")
				}
			}

			var record struct {
				Data struct {
					Assessment struct {
						Outcome      string
						Observations map[string]any
					}
					Reason struct{ Code string }
					IO     struct {
						Attempts  int `json:"requests_attempted"`
						Successes int `json:"requests_succeeded"`
						Limit     int `json:"max_requests"`
					}
				}
			}
			if err := json.Unmarshal(encoded, &record); err != nil {
				t.Fatal("decode observation")
			}
			wantOutcome := "observed"
			if tc.reason == "leaf_names_incomplete" {
				wantOutcome = "inconclusive"
			}
			data := record.Data
			if data.Assessment.Outcome != wantOutcome || data.Reason.Code != tc.reason {
				t.Fatalf("outcome=%q reason=%q, want %q and %q", data.Assessment.Outcome, data.Reason.Code, wantOutcome, tc.reason)
			}
			if data.IO.Attempts != 1 || data.IO.Successes != 1 || data.IO.Limit != 1 {
				t.Fatal("unexpected request accounting")
			}
			for _, field := range []struct {
				name, status string
				count        int
			}{{"subject", tc.subjectStatus, tc.subjectCount}, {"issuer", tc.issuerStatus, tc.issuerCount}} {
				observed := data.Assessment.Observations
				if observed[field.name+"_status"] != field.status {
					t.Fatalf("unexpected %s status, want %s", field.name, field.status)
				}
				count, present := observed[field.name+"_rfc1918_occurrences"]
				if (field.count < 0 && present) || (field.count >= 0 && count != float64(field.count)) {
					t.Fatalf("unexpected %s count, want %d (-1 means absent)", field.name, field.count)
				}
			}
		})
	}
}
