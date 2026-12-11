package scan

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SiriusScan/app-scanner/internal/scribe"
	"github.com/SiriusScan/go-api/sirius"
)

type vcenterFixtureLogger struct {
	memoryScanLogger
	mu      sync.Mutex
	results []map[string]any
}

func (l *vcenterFixtureLogger) LogToolExecution(_ string, _ string, _ string, _ time.Duration, _ bool, result map[string]any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.results = append(l.results, result)
}

func (l *vcenterFixtureLogger) lastScribeResult() map[string]any {
	l.mu.Lock()
	defer l.mu.Unlock()
	for i := len(l.results) - 1; i >= 0; i-- {
		if _, ok := l.results[i]["completed"]; ok {
			return l.results[i]
		}
	}
	return nil
}

func vcenterSOAP(name, fullName, version, build, apiType, productLineID string) string {
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
  <soapenv:Body>
    <RetrieveServiceContentResponse xmlns="urn:vim25">
      <returnval>
        <about>
          <name>%s</name>
          <fullName>%s</fullName>
          <vendor>VMware, Inc.</vendor>
          <version>%s</version>
          <build>%s</build>
          <osType>linux-x64</osType>
          <productLineId>%s</productLineId>
          <apiType>%s</apiType>
        </about>
      </returnval>
    </RetrieveServiceContentResponse>
  </soapenv:Body>
</soapenv:Envelope>`, name, fullName, version, build, productLineID, apiType)
}

func vcenterPrefixedSOAP(name, fullName, version, build, apiType, productLineID string) string {
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:vim25="urn:vim25">
  <soapenv:Body>
    <vim25:RetrieveServiceContentResponse>
      <vim25:returnval>
        <vim25:about>
          <vim25:name>%s</vim25:name>
          <vim25:fullName>%s</vim25:fullName>
          <vim25:version>%s</vim25:version>
          <vim25:build>%s</vim25:build>
          <vim25:productLineId>%s</vim25:productLineId>
          <vim25:apiType>%s</vim25:apiType>
        </vim25:about>
      </vim25:returnval>
    </vim25:RetrieveServiceContentResponse>
  </soapenv:Body>
</soapenv:Envelope>`, name, fullName, version, build, productLineID, apiType)
}

func TestVCenterReleaseSavedProfile(t *testing.T) {
	ctx := context.Background()
	t.Setenv("SIRIUS_API_KEY", "fixture-key")
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	catalog := scribe.NewCatalog(os.Getenv("VCENTER_RELEASE_REPO"), nil)
	if err := catalog.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()

	cves2026All := []string{
		"CVE-2026-123890", "CVE-2026-59309", "CVE-2026-59310",
	}
	cves80U3b := append(append([]string{}, cves2026All...), "CVE-2024-38812")
	cves80U2e := append(append([]string{}, cves2026All...), "CVE-2024-37087")
	cves80U1e := append(append([]string{}, cves80U3b...), "CVE-2024-37087")
	cves80U2a := append(append([]string{}, cves80U1e...), "CVE-2024-37079", "CVE-2024-37080")
	cves70U3o := slices.Clone(cves80U2a)
	cves70U1a := []string{
		"CVE-2021-21972", "CVE-2021-21973", "CVE-2021-21985", "CVE-2021-21986",
		"CVE-2022-22982", "CVE-2022-31698",
		"CVE-2023-20892", "CVE-2023-20893", "CVE-2023-20894", "CVE-2023-20895", "CVE-2023-20896",
		"CVE-2023-34048",
		"CVE-2024-37079", "CVE-2024-37080", "CVE-2024-37087", "CVE-2024-38812",
		"CVE-2026-123890", "CVE-2026-59309", "CVE-2026-59310",
	}
	cves65U1 := []string{
		"CVE-2020-3976", "CVE-2020-3994",
		"CVE-2021-21972", "CVE-2021-21973", "CVE-2021-21980", "CVE-2021-21985", "CVE-2021-21986",
		"CVE-2022-22982", "CVE-2022-31698",
		"CVE-2023-20892", "CVE-2023-20893", "CVE-2023-20894", "CVE-2023-20895", "CVE-2023-20896",
		"CVE-2026-59309", "CVE-2026-59310",
	}
	cves60U3b := []string{
		"CVE-2017-4927",
		"CVE-2023-20892", "CVE-2023-20893", "CVE-2023-20894", "CVE-2023-20895", "CVE-2023-20896",
		"CVE-2026-59309", "CVE-2026-59310",
	}

	for _, tc := range []struct {
		name          string
		pathArg       string
		wantURI       string
		status        int
		contentType   string
		body          string
		wrongPort     bool
		forged        bool
		invalidPath   bool
		wantCVEs      []string
		forbiddenCVEs []string
		wantObserved  string
		wantLabel     string
		wantBuild     string
	}{
		{
			name:         "latest clean 8.0 U3m (build 25934264)",
			wantURI:      "/sdk",
			status:       http.StatusOK,
			contentType:  "text/xml; charset=utf-8",
			body:         vcenterSOAP("VMware vCenter Server", "VMware vCenter Server 8.0.3 build-25934264", "8.0.3", "25934264", "VirtualCenter", "vpx"),
			wantObserved: "8.0.3 build-25934264",
		},
		{
			name:         "latest clean 9.0.2.0200",
			wantURI:      "/sdk",
			status:       http.StatusOK,
			contentType:  "text/xml; charset=utf-8",
			body:         vcenterSOAP("VMware vCenter Server", "VMware vCenter Server 9.0.2.0200 build-25900001", "9.0.2.0200", "25900001", "VirtualCenter", "vpx"),
			wantObserved: "9.0.2.0200 build-25900001",
		},
		{
			name:          "patched 8.0 U3d boundary clears CVE-2024-38812 and 2021-2024 CVEs",
			wantURI:       "/sdk",
			status:        http.StatusOK,
			contentType:   "text/xml; charset=utf-8",
			body:          vcenterSOAP("VMware vCenter Server", "VMware vCenter Server 8.0.3 build-24322831", "8.0.3", "24322831", "VirtualCenter", "vpx"),
			wantCVEs:      cves2026All,
			forbiddenCVEs: []string{"CVE-2024-38812", "CVE-2024-37079", "CVE-2024-37080", "CVE-2024-37087"},
			wantObserved:  "8.0.3 build-24322831",
			wantLabel:     "8.0 Update 3d",
			wantBuild:     "24322831",
		},
		{
			name:          "vulnerable 8.0 U3b via verified build matches CVE-2024-38812 plus 2026 CVEs",
			wantURI:       "/sdk",
			status:        http.StatusOK,
			contentType:   "text/xml; charset=utf-8",
			body:          vcenterSOAP("VMware vCenter Server", "VMware vCenter Server 8.0.3 build-24262298", "8.0.3", "24262298", "VirtualCenter", "vpx"),
			wantCVEs:      cves80U3b,
			forbiddenCVEs: []string{"CVE-2024-37079", "CVE-2024-37080", "CVE-2024-37087", "CVE-2023-34048"},
			wantObserved:  "8.0.3 build-24262298",
			wantLabel:     "8.0 Update 3b",
			wantBuild:     "24262298",
		},
		{
			name:          "parallel train 8.0 U2e clears CVE-2024-38812 and CVE-2024-37079/37080",
			wantURI:       "/sdk",
			status:        http.StatusOK,
			contentType:   "text/xml; charset=utf-8",
			body:          vcenterSOAP("VMware vCenter Server", "VMware vCenter Server 8.0.2 build-24321653", "8.0.2", "24321653", "VirtualCenter", "vpx"),
			wantCVEs:      cves80U2e,
			forbiddenCVEs: []string{"CVE-2024-38812", "CVE-2024-37079", "CVE-2024-37080"},
			wantObserved:  "8.0.2 build-24321653",
			wantLabel:     "8.0 Update 2e",
			wantBuild:     "24321653",
		},
		{
			name:          "parallel train 8.0 U1e clears CVE-2024-37079/37080 and CVE-2023-34048",
			wantURI:       "/sdk",
			status:        http.StatusOK,
			contentType:   "text/xml; charset=utf-8",
			body:          vcenterSOAP("VMware vCenter Server", "VMware vCenter Server 8.0.1 build-24005165", "8.0.1", "24005165", "VirtualCenter", "vpx"),
			wantCVEs:      cves80U1e,
			forbiddenCVEs: []string{"CVE-2024-37079", "CVE-2024-37080", "CVE-2023-34048", "CVE-2023-20892"},
			wantObserved:  "8.0.1 build-24005165",
			wantLabel:     "8.0 Update 1e",
			wantBuild:     "24005165",
		},
		{
			name:          "multi-CVE 8.0 Update 2a via fullName and verified build",
			wantURI:       "/sdk",
			status:        http.StatusOK,
			contentType:   "text/xml; charset=utf-8",
			body:          vcenterSOAP("VMware vCenter Server", "VMware vCenter Server 8.0 Update 2a build-22617221", "8.0.2", "22617221", "VirtualCenter", "vpx"),
			wantCVEs:      cves80U2a,
			forbiddenCVEs: []string{"CVE-2023-34048", "CVE-2023-20892"},
			wantObserved:  "8.0.2 build-22617221",
			wantLabel:     "8.0 Update 2a",
			wantBuild:     "22617221",
		},
		{
			name:          "namespace-prefixed 7.0 Update 3o on custom SDK path",
			pathArg:       "/custom/sdk",
			wantURI:       "/custom/sdk",
			status:        http.StatusOK,
			contentType:   "application/soap+xml; charset=utf-8",
			body:          vcenterPrefixedSOAP("VMware vCenter Server", "VMware vCenter Server 7.0 Update 3o build-22357613", "7.0.3", "22357613", "VirtualCenter", "vpx"),
			wantCVEs:      cves70U3o,
			forbiddenCVEs: []string{"CVE-2023-34048", "CVE-2023-20892", "CVE-2022-31698", "CVE-2022-22982"},
			wantObserved:  "7.0.3 build-22357613",
			wantLabel:     "7.0 Update 3o",
			wantBuild:     "22357613",
		},
		{
			name:          "legacy 7.0 Update 1a multi-CVE (19 findings)",
			wantURI:       "/sdk",
			status:        http.StatusOK,
			contentType:   "text/xml; charset=utf-8",
			body:          vcenterSOAP("VMware vCenter Server", "VMware vCenter Server 7.0.1 build-17004997", "7.0.1", "17004997", "VirtualCenter", "vpx"),
			wantCVEs:      cves70U1a,
			forbiddenCVEs: []string{"CVE-2020-3976", "CVE-2020-3994", "CVE-2021-21980", "CVE-2017-4927", "CVE-2021-22005"},
			wantObserved:  "7.0.1 build-17004997",
			wantLabel:     "7.0 Update 1a",
			wantBuild:     "17004997",
		},
		{
			name:          "6.5 Update 1 via fullName clears CVE-2017-4927 and excludes bare-CPE evidence-limited CVEs",
			wantURI:       "/sdk",
			status:        http.StatusOK,
			contentType:   "text/xml; charset=utf-8",
			body:          vcenterSOAP("VMware vCenter Server", "VMware vCenter Server 6.5 Update 1 build-5973321", "6.5.0", "5973321", "VirtualCenter", "vpx"),
			wantCVEs:      cves65U1,
			forbiddenCVEs: []string{"CVE-2017-4927", "CVE-2021-22005", "CVE-2021-22011", "CVE-2026-123890"},
			wantObserved:  "6.5.0 build-5973321",
			wantLabel:     "6.5 Update 1",
			wantBuild:     "5973321",
		},
		{
			name:         "6.0 Update 3b via fullName label only (unmapped build) matches CVE-2017-4927",
			wantURI:      "/sdk",
			status:       http.StatusOK,
			contentType:  "text/xml; charset=utf-8",
			body:         vcenterSOAP("VMware vCenter Server", "VMware vCenter Server 6.0 Update 3b build-5318200", "6.0.0", "5318200", "VirtualCenter", "vpx"),
			wantCVEs:     cves60U3b,
			wantObserved: "6.0.0 build-5318200",
			wantLabel:    "6.0 Update 3b",
			wantBuild:    "5318200",
		},
		{
			name:          "9.0.2.0100 matches CVE-2026-123890 only and clears CVE-2026-59309/59310",
			wantURI:       "/sdk",
			status:        http.StatusOK,
			contentType:   "text/xml; charset=utf-8",
			body:          vcenterSOAP("VMware vCenter Server", "VMware vCenter Server 9.0.2.0100 build-25400001", "9.0.2.0100", "25400001", "VirtualCenter", "vpx"),
			wantCVEs:      []string{"CVE-2026-123890"},
			forbiddenCVEs: []string{"CVE-2026-59309", "CVE-2026-59310"},
			wantObserved:  "9.0.2.0100 build-25400001",
			wantLabel:     "9.0.2.0100",
			wantBuild:     "25400001",
		},
		{
			name:        "ESXi HostAgent explicitly rejected",
			wantURI:     "/sdk",
			status:      http.StatusOK,
			contentType: "text/xml; charset=utf-8",
			body:        vcenterSOAP("VMware ESXi", "VMware ESXi 8.0.3 build-24262298", "8.0.3", "24262298", "HostAgent", "embeddedEsx"),
		},
		{
			name:        "missing productLineId vpx rejected",
			wantURI:     "/sdk",
			status:      http.StatusOK,
			contentType: "text/xml; charset=utf-8",
			body:        vcenterSOAP("VMware vCenter Server", "VMware vCenter Server 8.0.3 build-24262298", "8.0.3", "24262298", "VirtualCenter", "embeddedEsx"),
		},
		{
			name:        "unmapped build without update label fails closed as build_update_ambiguous",
			wantURI:     "/sdk",
			status:      http.StatusOK,
			contentType: "text/xml; charset=utf-8",
			body:        vcenterSOAP("VMware vCenter Server", "VMware vCenter Server 8.0.3 build-24999999", "8.0.3", "24999999", "VirtualCenter", "vpx"),
		},
		{
			name:        "conflicting fullName update label and verified build fails closed",
			wantURI:     "/sdk",
			status:      http.StatusOK,
			contentType: "text/xml; charset=utf-8",
			body:        vcenterSOAP("VMware vCenter Server", "VMware vCenter Server 8.0 Update 3d build-24262298", "8.0.3", "24262298", "VirtualCenter", "vpx"),
		},
		{
			name:        "prerelease beta in fullName rejected",
			wantURI:     "/sdk",
			status:      http.StatusOK,
			contentType: "text/xml; charset=utf-8",
			body:        vcenterSOAP("VMware vCenter Server", "VMware vCenter Server 8.0 Update 3 Beta build-24262298", "8.0.3", "24262298", "VirtualCenter", "vpx"),
		},
		{
			name:        "prerelease rc in version rejected",
			wantURI:     "/sdk",
			status:      http.StatusOK,
			contentType: "text/xml; charset=utf-8",
			body:        vcenterSOAP("VMware vCenter Server", "VMware vCenter Server 8.0.3-rc1 build-24262298", "8.0.3-rc1", "24262298", "VirtualCenter", "vpx"),
		},
		{
			name:        "SOAP Fault rejected",
			wantURI:     "/sdk",
			status:      http.StatusOK,
			contentType: "text/xml; charset=utf-8",
			body:        `<?xml version="1.0"?><soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/"><soapenv:Body><soapenv:Fault><faultcode>ServerFaultCode</faultcode><faultstring>NotAuthenticated</faultstring></soapenv:Fault></soapenv:Body></soapenv:Envelope>`,
		},
		{
			name:        "truncated SOAP XML rejected",
			wantURI:     "/sdk",
			status:      http.StatusOK,
			contentType: "text/xml; charset=utf-8",
			body:        `<?xml version="1.0"?><soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/"><soapenv:Body><RetrieveServiceContentResponse xmlns="urn:vim25"><returnval><about><apiType>VirtualCenter</apiType><productLineId>vpx</productLineId><version>8.0.3</version><build>24262298</build>`,
		},
		{
			name:        "oversized truncated HTTP body rejected",
			wantURI:     "/sdk",
			status:      http.StatusOK,
			contentType: "text/xml; charset=utf-8",
			body:        vcenterSOAP("VMware vCenter Server", "VMware vCenter Server 8.0.3 build-24262298", "8.0.3", "24262298", "VirtualCenter", "vpx") + strings.Repeat("<!-- pad -->\n", 66000),
		},
		{
			name:        "HTTP 401 rejected",
			wantURI:     "/sdk",
			status:      http.StatusUnauthorized,
			contentType: "text/xml; charset=utf-8",
			body:        vcenterSOAP("VMware vCenter Server", "VMware vCenter Server 8.0.3 build-24262298", "8.0.3", "24262298", "VirtualCenter", "vpx"),
		},
		{
			name:        "HTTP 403 rejected",
			wantURI:     "/sdk",
			status:      http.StatusForbidden,
			contentType: "text/xml; charset=utf-8",
			body:        vcenterSOAP("VMware vCenter Server", "VMware vCenter Server 8.0.3 build-24262298", "8.0.3", "24262298", "VirtualCenter", "vpx"),
		},
		{
			name:        "HTTP 302 redirect rejected",
			wantURI:     "/sdk",
			status:      http.StatusFound,
			contentType: "text/xml; charset=utf-8",
			body:        vcenterSOAP("VMware vCenter Server", "VMware vCenter Server 8.0.3 build-24262298", "8.0.3", "24262298", "VirtualCenter", "vpx"),
		},
		{
			name:        "non-XML text/html response rejected",
			wantURI:     "/sdk",
			status:      http.StatusOK,
			contentType: "text/html; charset=utf-8",
			body:        vcenterSOAP("VMware vCenter Server", "VMware vCenter Server 8.0.3 build-24262298", "8.0.3", "24262298", "VirtualCenter", "vpx"),
		},
		{
			name:      "wrong endpoint port skipped before dial",
			wrongPort: true,
		},
		{
			name:        "invalid path rejected before dial",
			pathArg:     "//evil.example/sdk?x=1",
			invalidPath: true,
		},
		{
			name:   "forged profile args rejected before dial",
			forged: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var hits atomic.Int32
			var badReq atomic.Value
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				if r.Method != http.MethodPost {
					badReq.Store(fmt.Sprintf("got HTTP method %q, want POST", r.Method))
				}
				if tc.wantURI != "" && r.URL.RequestURI() != tc.wantURI {
					badReq.Store(fmt.Sprintf("got URI %q, want %q", r.URL.RequestURI(), tc.wantURI))
				}
				if ct := r.Header.Get("Content-Type"); ct != "text/xml; charset=utf-8" {
					badReq.Store(fmt.Sprintf("got Content-Type %q, want text/xml; charset=utf-8", ct))
				}
				if sa := r.Header.Get("SOAPAction"); sa != `"urn:vim25/7.0"` {
					badReq.Store(fmt.Sprintf("got SOAPAction %q, want %q", sa, `"urn:vim25/7.0"`))
				}
				reqBytes, _ := io.ReadAll(r.Body)
				if !strings.Contains(string(reqBytes), "RetrieveServiceContent") {
					badReq.Store(fmt.Sprintf("SOAP body missing RetrieveServiceContent: %q", string(reqBytes)))
				}
				if tc.status == http.StatusFound {
					w.Header().Set("Location", "/ui/")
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
				w.Header().Set("Content-Type", "text/xml; charset=utf-8")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(vcenterSOAP("VMware vCenter Server", "VMware vCenter Server 8.0.3 build-24262298", "8.0.3", "24262298", "VirtualCenter", "vpx")))
			}))
			defer decoy.Close()
			du, _ := url.Parse(decoy.URL)
			decoyPort, _ := strconv.Atoi(du.Port())

			kv := &fakeKVStore{data: map[string]string{"scan:vcenter-rel": encodeTestScan(t, activeTestScan("vcenter-rel", 1))}}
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

			logger := &vcenterFixtureLogger{}
			manager := &ScanManager{
				ctx: ctx, currentScanID: "vcenter-rel", apiBaseURL: api.URL, apiHTTPClient: api.Client(),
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
			if tc.forged {
				extra += `,"version":"7.0.1","build":"17004997"`
			}

			var profile Template
			raw := fmt.Appendf(nil, `{
				"id":"vcenter-rel","name":"vCenter release review","type":"custom",
				"enabled_scripts":["scribe:vcenter-release"],
				"scan_options":{"scan_types":["vulnerability"]},
				"scribe_policy_args":{"vcenter-release":{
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
					t.Fatalf("forged evidence escaped admission: %v", err)
				}
				if hits.Load() != 0 || decoyHits.Load() != 0 {
					t.Fatalf("unexpected dial on forged profile")
				}
				return
			}
			if tc.invalidPath {
				if err == nil {
					t.Fatalf("expected invalid path to be rejected at admission")
				}
				if hits.Load() != 0 || decoyHits.Load() != 0 {
					t.Fatalf("unexpected dial on invalid path")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			manager.scribeSelection = plan.scribeSelection
			manager.scribePolicyArgs = plan.scribePolicyArgs

			host := sirius.Host{IP: "127.0.0.1", Ports: []sirius.Port{
				{Number: port, Protocol: "tcp", State: "open", ServiceName: "https"},
				{Number: decoyPort, Protocol: "tcp", State: "open", ServiceName: "https"},
			}}
			reports := inventoryReportTally{}
			manager.forHostPorts("").runScribePhase(ctx, host.IP, host, nil, nil, &reports)

			if msg := badReq.Load(); msg != nil {
				t.Fatal(msg)
			}
			if decoyHits.Load() != 0 {
				t.Fatalf("decoy server received %d unexpected hits", decoyHits.Load())
			}
			if tc.wrongPort {
				if hits.Load() != 0 {
					t.Fatalf("expected 0 hits on wrongPort, got %d", hits.Load())
				}
			} else if hits.Load() != 1 {
				t.Fatalf("expected exactly 1 HTTP POST, got %d", hits.Load())
			}

			if summary := logger.lastScribeResult(); summary != nil {
				if summary["failed"] != 0 || summary["cancelled"] != 0 {
					t.Fatalf("unexpected scribe errors/cancellations: %+v", summary)
				}
			}

			if len(tc.wantCVEs) == 0 {
				if len(submitted) != 0 {
					t.Fatalf("unexpected submission: %+v", <-submitted)
				}
				return
			}

			if len(submitted) != 1 {
				t.Fatalf("got %d submissions, want 1", len(submitted))
			}
			req := <-submitted
			if req.Source.Name != "scribe" || req.Host.IP != host.IP || len(req.Host.Ports) != 0 {
				t.Fatalf("unexpected sourced submission header: %+v", req)
			}

			gotByVID := make(map[string]sirius.Vulnerability, len(req.Host.Vulnerabilities))
			gotCVEs := make([]string, 0, len(req.Host.Vulnerabilities))
			for _, v := range req.Host.Vulnerabilities {
				if strings.HasPrefix(v.VID, "CVE-") {
					t.Fatalf("emitted canonical CVE VID %q; expected SIRIUS-REVIEW-* only", v.VID)
				}
				if !strings.HasPrefix(v.VID, "SIRIUS-REVIEW-CVE-") {
					t.Fatalf("unexpected VID prefix: %q", v.VID)
				}
				if v.CVEID != "" || v.RiskScore != 0 || v.CVSSScore != 0 ||
					v.Severity != "informational" || v.Confidence != 0.3 ||
					!slices.Equal(v.Tags, []string{"scribe", "patch-review"}) {
					t.Fatalf("SIRIUS-REVIEW fields mismatch for %s: CVEID=%q RiskScore=%v CVSSScore=%v Severity=%q Confidence=%v Tags=%v",
						v.VID, v.CVEID, v.RiskScore, v.CVSSScore, v.Severity, v.Confidence, v.Tags)
				}
				if v.Metadata["port"] != float64(port) || v.Metadata["protocol"] != "tcp" ||
					v.Metadata["module_id"] != "vcenter-release" || v.Metadata["verdict"] != "unknown" ||
					v.Metadata["review"] != true || v.Metadata["evidence_class"] != "affected_release" {
					t.Fatalf("unexpected top-level metadata for %s: %#v", v.VID, v.Metadata)
				}
				dataBytes, err := json.Marshal(v.Metadata["data"])
				if err != nil {
					t.Fatal(err)
				}
				if len(dataBytes) >= 4096 {
					t.Fatalf("data exceeded 4 KiB bound: %d bytes", len(dataBytes))
				}

				cve := strings.TrimPrefix(v.VID, "SIRIUS-REVIEW-")
				if v.Metadata["related_cve"] != cve {
					t.Fatalf("top-level related_cve for %s = %#v, want %q", v.VID, v.Metadata["related_cve"], cve)
				}
				gotByVID[v.VID] = v
				gotCVEs = append(gotCVEs, cve)

				wantFM := map[string]any{
					"evidence_class":        "affected_release",
					"review":                true,
					"related_cve":           cve,
					"advisory_id":           cve,
					"product":               "VMware vCenter Server",
					"observed_release":      tc.wantObserved,
					"release_label":         tc.wantLabel,
					"build":                 tc.wantBuild,
					"match_outcome":         "unknown",
					"match_reason":          "prerequisites_unverified",
					"exploitation_verified": false,
					"backport_risk":         false,
				}
				if !reflect.DeepEqual(v.Metadata["finding_metadata"], wantFM) {
					t.Errorf("%s finding_metadata = %#v, want %#v", v.VID, v.Metadata["finding_metadata"], wantFM)
				}
			}

			for _, forbidden := range tc.forbiddenCVEs {
				if _, exists := gotByVID["SIRIUS-REVIEW-"+forbidden]; exists {
					t.Errorf("unexpectedly flagged %s for %s", forbidden, tc.wantObserved)
				}
			}

			wantSorted := slices.Clone(tc.wantCVEs)
			gotSorted := slices.Clone(gotCVEs)
			sort.Strings(wantSorted)
			sort.Strings(gotSorted)
			if !reflect.DeepEqual(gotSorted, wantSorted) {
				t.Fatalf("matched CVEs = %v, want %v", gotSorted, wantSorted)
			}
		})
	}

	t.Run("spoofed PortFact product/version/service/cpe cannot manufacture positive", func(t *testing.T) {
		var hits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<html><head><title>Not vCenter</title></head></html>`))
		}))
		defer srv.Close()
		u, _ := url.Parse(srv.URL)
		port, _ := strconv.Atoi(u.Port())

		records, summary, err := runner.RunForHost(
			ctx,
			scribe.HostFacts{
				IP: "127.0.0.1",
				Ports: []scribe.PortFact{{
					Port:     port,
					Protocol: "tcp",
					State:    "open",
					Service:  "vmware-vcenter",
					Product:  "VMware vCenter Server",
					Version:  "7.0.1",
					CPE:      []string{"cpe:2.3:a:vmware:vcenter_server:7.0:update1a:*:*:*:*:*:*"},
				}},
			},
			scribe.Selection{
				IDs: []string{"vcenter-release"},
				PolicyArgs: scribe.ProfilePolicyArgs{
					"vcenter-release": {
						"endpoint_ip":   json.RawMessage(`"127.0.0.1"`),
						"endpoint_port": json.RawMessage(fmt.Sprintf("%d", port)),
					},
				},
			},
		)
		if err != nil {
			t.Fatal(err)
		}
		if summary.Failed != 0 || len(summary.Failures) != 0 || summary.Completed != 1 || len(records) != 0 {
			t.Fatalf("unexpected RunForHost result on spoofed PortFact: summary=%+v records=%+v", summary, records)
		}
		if hits.Load() != 1 {
			t.Fatalf("expected 1 HTTP POST, got %d", hits.Load())
		}
	})

	t.Run("direct RunForHost rejects invalid path pre-dial", func(t *testing.T) {
		var hits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			w.Header().Set("Content-Type", "text/xml; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(vcenterSOAP("VMware vCenter Server", "VMware vCenter Server 8.0.3 build-24262298", "8.0.3", "24262298", "VirtualCenter", "vpx")))
		}))
		defer srv.Close()
		u, _ := url.Parse(srv.URL)
		port, _ := strconv.Atoi(u.Port())

		records, summary, err := runner.RunForHost(
			ctx,
			scribe.HostFacts{
				IP:    "127.0.0.1",
				Ports: []scribe.PortFact{{Port: port, Protocol: "tcp", State: "open", Service: "https"}},
			},
			scribe.Selection{
				IDs: []string{"vcenter-release"},
				PolicyArgs: scribe.ProfilePolicyArgs{
					"vcenter-release": {
						"endpoint_ip":   json.RawMessage(`"127.0.0.1"`),
						"endpoint_port": json.RawMessage(fmt.Sprintf("%d", port)),
						"path":          json.RawMessage(`"//evil.example/sdk?x=1"`),
					},
				},
			},
		)
		if err == nil && (summary.Failed != 0 || len(summary.Failures) != 0 || len(records) != 0) {
			t.Fatalf("unexpected RunForHost result on invalid path: summary=%+v records=%+v", summary, records)
		}
		if hits.Load() != 0 {
			t.Fatalf("expected 0 HTTP dials on invalid path, got %d", hits.Load())
		}
	})
}

func TestVCenterReleaseFailClosed(t *testing.T) {
	ctx := context.Background()
	t.Setenv("SIRIUS_API_KEY", "fixture-key")
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	catalog := scribe.NewCatalog(os.Getenv("VCENTER_RELEASE_REPO"), nil)
	if err := catalog.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "text/xml; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(vcenterSOAP("VMware vCenter Server", "VMware vCenter Server 8.0.3 build-24262298", "8.0.3", "24262298", "VirtualCenter", "vpx")))
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())

	records, summary, err := runner.RunForHost(
		ctx,
		scribe.HostFacts{
			IP:    "127.0.0.1",
			Ports: []scribe.PortFact{{Port: port, Protocol: "tcp", State: "open", Service: "https"}},
		},
		scribe.Selection{
			IDs: []string{"vcenter-release"},
			PolicyArgs: scribe.ProfilePolicyArgs{
				"vcenter-release": {
					"endpoint_ip":   json.RawMessage(`"127.0.0.1"`),
					"endpoint_port": json.RawMessage(fmt.Sprintf("%d", port)),
				},
			},
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	if summary.Failed != 0 || len(summary.Failures) != 0 || summary.Completed != 1 || len(records) != 0 {
		t.Fatalf("expected fail-closed RunForHost with 0 errors and 0 records, got summary=%+v records=%+v", summary, records)
	}
	if hits.Load() != 0 {
		t.Fatalf("expected 0 dials when release stdlib is absent, got %d", hits.Load())
	}

	kv := &fakeKVStore{data: map[string]string{"scan:vcenter-fc": encodeTestScan(t, activeTestScan("vcenter-fc", 1))}}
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

	logger := &vcenterFixtureLogger{}
	sm := &ScanManager{
		ctx: ctx, currentScanID: "vcenter-fc", apiBaseURL: api.URL, apiHTTPClient: api.Client(),
		scanUpdater: &ScanUpdater{kvStore: kv, keyed: true}, kvStore: kv, logger: logger,
		scribe: &scribeRuntime{catalog: catalog, runner: runner},
	}

	var profile Template
	raw := fmt.Appendf(nil, `{
		"id":"vcenter-fc","name":"vCenter fail-closed","type":"custom",
		"enabled_scripts":["scribe:vcenter-release"],
		"scan_options":{"scan_types":["vulnerability"]},
		"scribe_policy_args":{"vcenter-release":{
			"endpoint_ip":"127.0.0.1","endpoint_port":%d}}
	}`, port)
	if err := json.Unmarshal(raw, &profile); err != nil {
		t.Fatal(err)
	}
	templates := NewTemplateManager(kv)
	if err := templates.CreateTemplate(ctx, &profile); err != nil {
		t.Fatal(err)
	}
	plan, err := resolveScanPlanWithModules(ctx, ScanOptions{TemplateID: profile.ID}, templates.GetTemplate, sm.scribeResolver(), nil)
	if err != nil {
		t.Fatal(err)
	}
	sm.scribeSelection = plan.scribeSelection
	sm.scribePolicyArgs = plan.scribePolicyArgs

	host := sirius.Host{IP: "127.0.0.1", Ports: []sirius.Port{
		{Number: port, Protocol: "tcp", State: "open", ServiceName: "https"},
	}}
	reports := inventoryReportTally{}
	sm.forHostPorts("").runScribePhase(ctx, host.IP, host, nil, nil, &reports)

	if len(submitted) != 0 {
		t.Fatalf("expected 0 submissions in fail-closed mode, got %d", len(submitted))
	}
	if reports != (inventoryReportTally{}) {
		t.Fatalf("expected empty inventoryReportTally, got %+v", reports)
	}
	if hits.Load() != 0 {
		t.Fatalf("expected 0 HTTP dials in fail-closed phase, got %d", hits.Load())
	}
	if s := logger.lastScribeResult(); s != nil {
		if s["failed"] != 0 || s["cancelled"] != 0 || s["records"] != 0 {
			t.Fatalf("unexpected scribe phase summary in fail-closed mode: %+v", s)
		}
	}
}
