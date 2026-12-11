package scan

import (
	"context"
	"encoding/json"
	"fmt"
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

type atsSquidFixtureLogger struct {
	memoryScanLogger
	mu      sync.Mutex
	results []map[string]any
}

func (l *atsSquidFixtureLogger) LogToolExecution(_ string, _ string, _ string, _ time.Duration, _ bool, result map[string]any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.results = append(l.results, result)
}

func (l *atsSquidFixtureLogger) lastScribeResult() map[string]any {
	l.mu.Lock()
	defer l.mu.Unlock()
	for i := len(l.results) - 1; i >= 0; i-- {
		if _, ok := l.results[i]["completed"]; ok {
			return l.results[i]
		}
	}
	return nil
}

func TestATSSquidReleaseSavedProfile(t *testing.T) {
	ctx := context.Background()
	t.Setenv("SIRIUS_API_KEY", "fixture-key")
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	catalog := scribe.NewCatalog(os.Getenv("ATS_SQUID_RELEASE_REPO"), nil)
	if err := catalog.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()

	ats924CVEs := []string{
		"CVE-2023-38522", "CVE-2024-35161", "CVE-2024-35296",
	}
	ats910CVEs := append(append([]string{}, ats924CVEs...),
		"CVE-2021-37147", "CVE-2021-37149", "CVE-2021-41585", "CVE-2021-43082",
	)
	ats901CVEs := append(append([]string{}, ats910CVEs...), "CVE-2021-37148")

	squid74CVEs := []string{
		"CVE-2026-32748", "CVE-2026-33515", "CVE-2026-33526",
	}
	squid71CVEs := append(append([]string{}, squid74CVEs...), "CVE-2025-62168")
	squid69CVEs := append(append([]string{}, squid71CVEs...), "CVE-2024-45802")
	squid502CVEs := append(append([]string{}, squid69CVEs...), "CVE-2020-25097", "CVE-2020-14058")
	squid3528CVEs := append(append([]string{}, squid502CVEs...), "CVE-2018-1000027", "CVE-2018-19132")
	squid3527CVEs := append(append([]string{}, squid3528CVEs...), "CVE-2018-1000024", "CVE-2018-1172")
	squid351CVEs := []string{
		"CVE-2026-32748", "CVE-2026-33515", "CVE-2026-33526", "CVE-2025-62168",
		"CVE-2024-45802", "CVE-2020-25097", "CVE-2020-14058", "CVE-2018-1000024",
		"CVE-2018-1000027", "CVE-2018-19132", "CVE-2016-10002", "CVE-2016-10003",
		"CVE-2016-2390", "CVE-2016-2569", "CVE-2016-2570", "CVE-2016-2571",
		"CVE-2016-4052", "CVE-2016-4053", "CVE-2016-4054", "CVE-2016-4553",
		"CVE-2016-4554", "CVE-2016-4555", "CVE-2016-4556",
	}
	squid405CVEs := []string{
		"CVE-2026-32748", "CVE-2026-33515", "CVE-2026-33526", "CVE-2025-62168",
		"CVE-2024-45802", "CVE-2020-25097", "CVE-2020-14058", "CVE-2018-1000024",
		"CVE-2018-1000027", "CVE-2018-19132", "CVE-2016-10002", "CVE-2016-10003",
		"CVE-2016-2390", "CVE-2016-2569", "CVE-2016-2570", "CVE-2016-2571",
		"CVE-2016-2572", "CVE-2016-4052", "CVE-2016-4053", "CVE-2016-4054",
		"CVE-2016-4553", "CVE-2016-4555", "CVE-2016-4556",
	}
	squid3113CVEs := []string{
		"CVE-2026-32748", "CVE-2026-33515", "CVE-2026-33526", "CVE-2025-62168",
		"CVE-2024-45802", "CVE-2020-25097", "CVE-2020-14058", "CVE-2018-1000024",
		"CVE-2018-1000027", "CVE-2018-19132", "CVE-2016-2390", "CVE-2016-2569",
		"CVE-2016-2570", "CVE-2016-2571", "CVE-2016-4052", "CVE-2016-4053",
		"CVE-2016-4054", "CVE-2016-4553", "CVE-2016-4554", "CVE-2016-4555",
		"CVE-2016-4556",
	}

	boolPtr := func(b bool) *bool { return &b }

	for _, tc := range []struct {
		name           string
		product        string
		pathArg        string
		proxyHeader    string
		attestHeader   *bool
		wantURI        string
		status         int
		headers        map[string][]string
		body           string
		wrongPort      bool
		forged         bool
		invalidPath    bool
		expectZeroDial bool
		wantCVEs       []string
		forbiddenCVEs  []string
		wantProduct    string
		wantProvenance string
		wantObserved   string
	}{
		// --- Apache Traffic Server (12 rows) ---
		{
			name:        "ATS patched 9.2.5 clean",
			product:     "ats",
			wantURI:     "/",
			status:      http.StatusOK,
			headers:     map[string][]string{"Server": {"ATS/9.2.5"}},
			wantProduct: "Apache Traffic Server",
		},
		{
			name:        "ATS patched 8.1.11 clean",
			product:     "ats",
			wantURI:     "/",
			status:      http.StatusOK,
			headers:     map[string][]string{"Server": {"ApacheTrafficServer/8.1.11"}},
			wantProduct: "Apache Traffic Server",
		},
		{
			name:        "ATS clean 7.0.1 outside all ranges",
			product:     "ats",
			wantURI:     "/",
			status:      http.StatusOK,
			headers:     map[string][]string{"Server": {"ATS/7.0.1"}},
			wantProduct: "Apache Traffic Server",
		},
		{
			name:           "ATS 9.2.4 via Server ATS banner matches 3 CVEs",
			product:        "ats",
			wantURI:        "/",
			status:         http.StatusNotFound,
			headers:        map[string][]string{"Server": {"ATS/9.2.4"}},
			wantCVEs:       ats924CVEs,
			forbiddenCVEs:  []string{"CVE-2021-37147", "CVE-2017-5660"},
			wantProduct:    "Apache Traffic Server",
			wantProvenance: "http_server_banner",
			wantObserved:   "9.2.4",
		},
		{
			name:           "ATS 9.1.0 via ApacheTrafficServer banner with consistent single-hop Via",
			product:        "ats",
			pathArg:        "/status",
			wantURI:        "/status",
			status:         http.StatusOK,
			headers:        map[string][]string{
				"Server": {"ApacheTrafficServer/9.1.0"},
				"Via":    {"http/1.1 edge01 (ApacheTrafficServer/9.1.0 [uScMsSf pSeN:t cCMi p sS])"},
			},
			wantCVEs:       ats910CVEs,
			forbiddenCVEs:  []string{"CVE-2021-37148"},
			wantProduct:    "Apache Traffic Server",
			wantProvenance: "http_server_banner",
			wantObserved:   "9.1.0",
		},
		{
			name:           "ATS 9.0.1 matches all 8 modern 9.x CVEs including CVE-2021-37148",
			product:        "ats",
			wantURI:        "/",
			status:         http.StatusOK,
			headers:        map[string][]string{"Server": {"ATS/9.0.1"}},
			wantCVEs:       ats901CVEs,
			wantProduct:    "Apache Traffic Server",
			wantProvenance: "http_server_banner",
			wantObserved:   "9.0.1",
		},
		{
			name:           "ATS 8.1.2 matches all 8 modern 8.x CVEs",
			product:        "ats",
			wantURI:        "/",
			status:         http.StatusOK,
			headers:        map[string][]string{"Server": {"ATS/8.1.2"}},
			wantCVEs:       ats901CVEs,
			wantProduct:    "Apache Traffic Server",
			wantProvenance: "http_server_banner",
			wantObserved:   "8.1.2",
		},
		{
			name:           "ATS 7.0.0 matches CVE-2017-5660 and CVE-2017-7671",
			product:        "ats",
			wantURI:        "/",
			status:         http.StatusOK,
			headers:        map[string][]string{"Server": {"ATS/7.0.0"}},
			wantCVEs:       []string{"CVE-2017-5660", "CVE-2017-7671"},
			wantProduct:    "Apache Traffic Server",
			wantProvenance: "http_server_banner",
			wantObserved:   "7.0.0",
		},
		{
			name:           "ATS 6.0.0 excludes min_exclusive > 6.0.0 CVE-2017-7671",
			product:        "ats",
			wantURI:        "/",
			status:         http.StatusOK,
			headers:        map[string][]string{"Server": {"ATS/6.0.0"}},
			wantCVEs:       []string{"CVE-2017-5660"},
			forbiddenCVEs:  []string{"CVE-2017-7671"},
			wantProduct:    "Apache Traffic Server",
			wantProvenance: "http_server_banner",
			wantObserved:   "6.0.0",
		},
		{
			name:           "ATS 6.0.1 includes > 6.0.0 CVE-2017-7671 and CVE-2017-5660",
			product:        "ats",
			wantURI:        "/",
			status:         http.StatusOK,
			headers:        map[string][]string{"Server": {"ATS/6.0.1"}},
			wantCVEs:       []string{"CVE-2017-5660", "CVE-2017-7671"},
			wantProduct:    "Apache Traffic Server",
			wantProvenance: "http_server_banner",
			wantObserved:   "6.0.1",
		},
		{
			name:           "ATS 5.3.1 matches CVE-2015-5168, CVE-2017-7671, and CVE-2017-5660",
			product:        "ats",
			wantURI:        "/",
			status:         http.StatusOK,
			headers:        map[string][]string{"Server": {"ATS/5.3.1"}},
			wantCVEs:       []string{"CVE-2015-5168", "CVE-2017-7671", "CVE-2017-5660"},
			wantProduct:    "Apache Traffic Server",
			wantProvenance: "http_server_banner",
			wantObserved:   "5.3.1",
		},
		{
			name:           "ATS 5.1.0 matches exact CVE-2014-3624 and CVE-2017-5660",
			product:        "ats",
			wantURI:        "/",
			status:         http.StatusOK,
			headers:        map[string][]string{"Server": {"ATS/5.1.0"}},
			wantCVEs:       []string{"CVE-2014-3624", "CVE-2017-5660"},
			forbiddenCVEs:  []string{"CVE-2017-7671", "CVE-2015-5168"},
			wantProduct:    "Apache Traffic Server",
			wantProvenance: "http_server_banner",
			wantObserved:   "5.1.0",
		},
		{
			name:    "ATS prerelease 6.2.1-rc0 rejected",
			product: "ats",
			wantURI: "/",
			status:  http.StatusOK,
			headers: map[string][]string{"Server": {"ATS/6.2.1-rc0"}},
		},
		{
			name:    "ATS downstream backport Ubuntu banner rejected",
			product: "ats",
			wantURI: "/",
			status:  http.StatusOK,
			headers: map[string][]string{"Server": {"ATS/9.2.4 (Ubuntu)"}},
		},
		{
			name:    "ATS downstream dfsg qualifier rejected",
			product: "ats",
			wantURI: "/",
			status:  http.StatusOK,
			headers: map[string][]string{"Server": {"ATS/9.2.4+dfsg"}},
		},
		{
			name:    "ATS ambiguous multi-hop Via chain rejected",
			product: "ats",
			wantURI: "/",
			status:  http.StatusOK,
			headers: map[string][]string{
				"Server": {"ATS/9.2.4"},
				"Via":    {"http/1.1 edge1 (ApacheTrafficServer/9.2.4), http/1.1 edge2 (ApacheTrafficServer/9.2.5)"},
			},
		},
		{
			name:    "ATS duplicate Via headers rejected",
			product: "ats",
			wantURI: "/",
			status:  http.StatusOK,
			headers: map[string][]string{
				"Server": {"ATS/9.2.4"},
				"Via":    {"http/1.1 edge1 (ApacheTrafficServer/9.2.4)", "http/1.1 edge2 (ApacheTrafficServer/9.2.4)"},
			},
		},
		{
			name:    "ATS competing proxy Via rejected",
			product: "ats",
			wantURI: "/",
			status:  http.StatusOK,
			headers: map[string][]string{
				"Server": {"ATS/9.2.4"},
				"Via":    {"1.1 cache01 (squid/6.9)"},
			},
		},
		{
			name:    "ATS conflicting Via version rejected",
			product: "ats",
			wantURI: "/",
			status:  http.StatusOK,
			headers: map[string][]string{
				"Server": {"ATS/9.2.4"},
				"Via":    {"http/1.1 edge1 (ApacheTrafficServer/9.2.5)"},
			},
		},
		{
			name:    "ATS non-3-part version 9.2 rejected",
			product: "ats",
			wantURI: "/",
			status:  http.StatusOK,
			headers: map[string][]string{"Server": {"ATS/9.2"}},
		},
		{
			name:    "ATS 4-part version 9.2.4.1 rejected",
			product: "ats",
			wantURI: "/",
			status:  http.StatusOK,
			headers: map[string][]string{"Server": {"ATS/9.2.4.1"}},
		},
		{
			name:    "ATS HTTP 407 proxy auth rejected",
			product: "ats",
			wantURI: "/",
			status:  http.StatusProxyAuthRequired,
			headers: map[string][]string{"Server": {"ATS/9.2.4"}},
		},
		{
			name:    "ATS HTTP 401 unauthorized rejected",
			product: "ats",
			wantURI: "/",
			status:  http.StatusUnauthorized,
			headers: map[string][]string{"Server": {"ATS/9.2.4"}},
		},
		{
			name:    "ATS HTTP 403 forbidden rejected",
			product: "ats",
			wantURI: "/",
			status:  http.StatusForbidden,
			headers: map[string][]string{"Server": {"ATS/9.2.4"}},
		},
		{
			name:    "ATS HTTP 302 redirect rejected",
			product: "ats",
			wantURI: "/",
			status:  http.StatusFound,
			headers: map[string][]string{"Server": {"ATS/9.2.4"}, "Location": {"https://example.invalid/"}},
		},
		{
			name:    "ATS truncated oversized body rejected",
			product: "ats",
			wantURI: "/",
			status:  http.StatusOK,
			headers: map[string][]string{"Server": {"ATS/9.2.4"}},
			body:    strings.Repeat("A", 800*1024),
		},

		// --- Squid (25 rows, PR #30 fail-closed unattested + opt-in operator attestation) ---
		{
			name:           "Squid unattested stock listener performs 0 dials",
			product:        "squid",
			status:         http.StatusOK,
			headers:        map[string][]string{"Server": {"squid/6.9"}, "X-Squid-Release": {"Squid/6.9"}},
			expectZeroDial: true,
		},
		{
			name:           "Squid attest=false performs 0 dials even with header configured",
			product:        "squid",
			proxyHeader:    "X-Squid-Release",
			attestHeader:   boolPtr(false),
			status:         http.StatusOK,
			headers:        map[string][]string{"X-Squid-Release": {"Squid/6.9"}},
			expectZeroDial: true,
		},
		{
			name:           "Squid attest=true without proxy_release_header performs 0 dials",
			product:        "squid",
			attestHeader:   boolPtr(true),
			status:         http.StatusOK,
			headers:        map[string][]string{"Server": {"squid/6.9"}},
			expectZeroDial: true,
		},
		{
			name:           "Squid malformed non-X header rejected pre-dial",
			product:        "squid",
			proxyHeader:    "Server",
			attestHeader:   boolPtr(true),
			status:         http.StatusOK,
			headers:        map[string][]string{"Server": {"Squid/6.9"}},
			expectZeroDial: true,
		},
		{
			name:           "Squid malformed dot header rejected pre-dial",
			product:        "squid",
			proxyHeader:    "X-Squid.Release",
			attestHeader:   boolPtr(true),
			status:         http.StatusOK,
			headers:        map[string][]string{"X-Squid.Release": {"Squid/6.9"}},
			expectZeroDial: true,
		},
		{
			name:           "Squid malformed underscore header rejected pre-dial",
			product:        "squid",
			proxyHeader:    "X-Squid_Release",
			attestHeader:   boolPtr(true),
			status:         http.StatusOK,
			headers:        map[string][]string{"X-Squid_Release": {"Squid/6.9"}},
			expectZeroDial: true,
		},
		{
			name:           "Squid oversized header name > 64 chars rejected pre-dial",
			product:        "squid",
			proxyHeader:    "X-" + strings.Repeat("A", 63),
			attestHeader:   boolPtr(true),
			status:         http.StatusOK,
			headers:        map[string][]string{"X-Squid-Release": {"Squid/6.9"}},
			expectZeroDial: true,
		},
		{
			name:         "Squid attested ignores stock Server squid and Via when custom header missing",
			product:      "squid",
			proxyHeader:  "X-Squid-Release",
			attestHeader: boolPtr(true),
			wantURI:      "/",
			status:       http.StatusBadRequest,
			headers: map[string][]string{
				"Server": {"squid/6.9"},
				"Via":    {"1.1 proxy01 (squid/6.9)"},
			},
		},
		{
			name:         "Squid attested rejects duplicate custom header lines",
			product:      "squid",
			proxyHeader:  "X-Squid-Release",
			attestHeader: boolPtr(true),
			wantURI:      "/",
			status:       http.StatusOK,
			headers:      map[string][]string{"X-Squid-Release": {"Squid/6.9", "Squid/6.9"}},
		},
		{
			name:         "Squid attested rejects lowercase squid prefix",
			product:      "squid",
			proxyHeader:  "X-Squid-Release",
			attestHeader: boolPtr(true),
			wantURI:      "/",
			status:       http.StatusOK,
			headers:      map[string][]string{"X-Squid-Release": {"squid/6.9"}},
		},
		{
			name:         "Squid attested rejects prerelease 7.4-rc1",
			product:      "squid",
			proxyHeader:  "X-Squid-Release",
			attestHeader: boolPtr(true),
			wantURI:      "/",
			status:       http.StatusOK,
			headers:      map[string][]string{"X-Squid-Release": {"Squid/7.4-rc1"}},
		},
		{
			name:         "Squid attested rejects distro backport 6.9-1ubuntu1",
			product:      "squid",
			proxyHeader:  "X-Squid-Release",
			attestHeader: boolPtr(true),
			wantURI:      "/",
			status:       http.StatusOK,
			headers:      map[string][]string{"X-Squid-Release": {"Squid/6.9-1ubuntu1"}},
		},
		{
			name:         "Squid attested rejects HTTP 407",
			product:      "squid",
			proxyHeader:  "X-Squid-Release",
			attestHeader: boolPtr(true),
			wantURI:      "/",
			status:       http.StatusProxyAuthRequired,
			headers:      map[string][]string{"X-Squid-Release": {"Squid/6.9"}},
		},
		{
			name:         "Squid attested patched 7.5 clean",
			product:      "squid",
			proxyHeader:  "X-Squid-Release",
			attestHeader: boolPtr(true),
			wantURI:      "/",
			status:       http.StatusOK,
			headers:      map[string][]string{"X-Squid-Release": {"Squid/7.5"}},
		},
		{
			name:           "Squid attested 7.4 matches 3 ICP CVEs with operator_attested provenance",
			product:        "squid",
			proxyHeader:    "X-Squid-Release",
			attestHeader:   boolPtr(true),
			wantURI:        "/",
			status:         http.StatusBadRequest,
			headers:        map[string][]string{"X-Squid-Release": {"Squid/7.4"}, "Server": {"squid/3.0"}},
			wantCVEs:       squid74CVEs,
			forbiddenCVEs:  []string{"CVE-2025-62168"},
			wantProduct:    "Squid",
			wantProvenance: "operator_attested",
			wantObserved:   "7.4",
		},
		{
			name:           "Squid attested 7.1 matches 4 CVEs",
			product:        "squid",
			proxyHeader:    "x-proxy-release",
			attestHeader:   boolPtr(true),
			wantURI:        "/",
			status:         http.StatusOK,
			headers:        map[string][]string{"X-Proxy-Release": {"Squid/7.1"}},
			wantCVEs:       squid71CVEs,
			forbiddenCVEs:  []string{"CVE-2024-45802"},
			wantProduct:    "Squid",
			wantProvenance: "operator_attested",
			wantObserved:   "7.1",
		},
		{
			name:           "Squid attested 6.9 matches 5 CVEs",
			product:        "squid",
			proxyHeader:    "X-Squid-Release",
			attestHeader:   boolPtr(true),
			wantURI:        "/",
			status:         http.StatusOK,
			headers:        map[string][]string{"X-Squid-Release": {"Squid/6.9"}},
			wantCVEs:       squid69CVEs,
			wantProduct:    "Squid",
			wantProvenance: "operator_attested",
			wantObserved:   "6.9",
		},
		{
			name:           "Squid attested 5.0.2 matches 7 CVEs",
			product:        "squid",
			proxyHeader:    "X-Squid-Release",
			attestHeader:   boolPtr(true),
			wantURI:        "/",
			status:         http.StatusOK,
			headers:        map[string][]string{"X-Squid-Release": {"Squid/5.0.2"}},
			wantCVEs:       squid502CVEs,
			wantProduct:    "Squid",
			wantProvenance: "operator_attested",
			wantObserved:   "5.0.2",
		},
		{
			name:           "Squid attested 3.5.27 matches exact CVE-2018-1172 (11 CVEs)",
			product:        "squid",
			proxyHeader:    "X-Squid-Release",
			attestHeader:   boolPtr(true),
			wantURI:        "/",
			status:         http.StatusOK,
			headers:        map[string][]string{"X-Squid-Release": {"Squid/3.5.27"}},
			wantCVEs:       squid3527CVEs,
			wantProduct:    "Squid",
			wantProvenance: "operator_attested",
			wantObserved:   "3.5.27",
		},
		{
			name:           "Squid attested 3.5.28 excludes exact CVE-2018-1172 and CVE-2018-1000024 (9 CVEs)",
			product:        "squid",
			proxyHeader:    "X-Squid-Release",
			attestHeader:   boolPtr(true),
			wantURI:        "/",
			status:         http.StatusOK,
			headers:        map[string][]string{"X-Squid-Release": {"Squid/3.5.28"}},
			wantCVEs:       squid3528CVEs,
			forbiddenCVEs:  []string{"CVE-2018-1172", "CVE-2018-1000024"},
			wantProduct:    "Squid",
			wantProvenance: "operator_attested",
			wantObserved:   "3.5.28",
		},
		{
			name:           "Squid attested 3.5.1 matches 23 CVEs",
			product:        "squid",
			proxyHeader:    "X-Squid-Release",
			attestHeader:   boolPtr(true),
			wantURI:        "/",
			status:         http.StatusOK,
			headers:        map[string][]string{"X-Squid-Release": {"Squid/3.5.1"}},
			wantCVEs:       squid351CVEs,
			forbiddenCVEs:  []string{"CVE-2018-1172", "CVE-2016-2572"},
			wantProduct:    "Squid",
			wantProvenance: "operator_attested",
			wantObserved:   "3.5.1",
		},
		{
			name:           "Squid attested 4-part 3.5.0.1 matches 23 CVEs",
			product:        "squid",
			proxyHeader:    "X-Squid-Release",
			attestHeader:   boolPtr(true),
			wantURI:        "/",
			status:         http.StatusOK,
			headers:        map[string][]string{"X-Squid-Release": {"Squid/3.5.0.1"}},
			wantCVEs:       squid351CVEs,
			wantProduct:    "Squid",
			wantProvenance: "operator_attested",
			wantObserved:   "3.5.0.1",
		},
		{
			name:           "Squid attested 4.0.5 matches 23 CVEs including CVE-2016-2572",
			product:        "squid",
			proxyHeader:    "X-Squid-Release",
			attestHeader:   boolPtr(true),
			wantURI:        "/",
			status:         http.StatusOK,
			headers:        map[string][]string{"X-Squid-Release": {"Squid/4.0.5"}},
			wantCVEs:       squid405CVEs,
			forbiddenCVEs:  []string{"CVE-2018-1172", "CVE-2016-4554"},
			wantProduct:    "Squid",
			wantProvenance: "operator_attested",
			wantObserved:   "4.0.5",
		},
		{
			name:           "Squid attested 3.1.13 excluded from CVE-2016-10002",
			product:        "squid",
			proxyHeader:    "X-Squid-Release",
			attestHeader:   boolPtr(true),
			wantURI:        "/",
			status:         http.StatusOK,
			headers:        map[string][]string{"X-Squid-Release": {"Squid/3.1.13"}},
			wantCVEs:       squid3113CVEs,
			forbiddenCVEs:  []string{"CVE-2016-10002", "CVE-2016-10003"},
			wantProduct:    "Squid",
			wantProvenance: "operator_attested",
			wantObserved:   "3.1.13",
		},

		// --- Endpoint pinning and admission checks ---
		{
			name:           "wrong endpoint port skipped before dial",
			product:        "ats",
			wrongPort:      true,
			expectZeroDial: true,
		},
		{
			name:           "invalid path rejected at admission",
			product:        "ats",
			pathArg:        "//evil.example/status?x=1",
			invalidPath:    true,
			expectZeroDial: true,
		},
		{
			name:           "forged profile args rejected at admission",
			product:        "ats",
			forged:         true,
			expectZeroDial: true,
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
				for k, vals := range tc.headers {
					for _, v := range vals {
						w.Header().Add(k, v)
					}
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
				w.Header().Set("Server", "ATS/9.0.1")
				w.Header().Set("X-Squid-Release", "Squid/3.5.1")
				w.WriteHeader(http.StatusOK)
			}))
			defer decoy.Close()
			du, _ := url.Parse(decoy.URL)
			decoyPort, _ := strconv.Atoi(du.Port())

			kv := &fakeKVStore{data: map[string]string{"scan:ats-squid": encodeTestScan(t, activeTestScan("ats-squid", 1))}}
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

			logger := &atsSquidFixtureLogger{}
			manager := &ScanManager{
				ctx: ctx, currentScanID: "ats-squid", apiBaseURL: api.URL, apiHTTPClient: api.Client(),
				scanUpdater: &ScanUpdater{kvStore: kv, keyed: true}, kvStore: kv, logger: logger,
				scribe: &scribeRuntime{catalog: catalog, runner: runner},
			}

			selectedPort := port
			if tc.wrongPort {
				selectedPort = 1
			}
			extra := fmt.Sprintf(`,"product":%q`, tc.product)
			if tc.pathArg != "" {
				extra += fmt.Sprintf(`,"path":%q`, tc.pathArg)
			}
			if tc.proxyHeader != "" {
				extra += fmt.Sprintf(`,"proxy_release_header":%q`, tc.proxyHeader)
			}
			if tc.attestHeader != nil {
				extra += fmt.Sprintf(`,"attest_proxy_release_header":%v`, *tc.attestHeader)
			}
			if tc.forged {
				extra += `,"version":"9.0.1","review":true`
			}

			var profile Template
			raw := fmt.Appendf(nil, `{
				"id":"ats-squid","name":"ATS and Squid release review","type":"custom",
				"enabled_scripts":["scribe:ats-squid-release"],
				"scan_options":{"scan_types":["vulnerability"]},
				"scribe_policy_args":{"ats-squid-release":{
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
				{Number: port, Protocol: "tcp", State: "open", ServiceName: "http-proxy"},
				{Number: decoyPort, Protocol: "tcp", State: "open", ServiceName: "http-proxy"},
			}}
			reports := inventoryReportTally{}
			manager.forHostPorts("").runScribePhase(ctx, host.IP, host, nil, nil, &reports)

			if msg := badURI.Load(); msg != nil {
				t.Fatal(msg)
			}
			if decoyHits.Load() != 0 {
				t.Fatalf("decoy server received %d unexpected hits", decoyHits.Load())
			}
			if tc.expectZeroDial {
				if hits.Load() != 0 {
					t.Fatalf("expected 0 HTTP dials, got %d", hits.Load())
				}
			} else if hits.Load() != 1 {
				t.Fatalf("expected exactly 1 HTTP GET, got %d", hits.Load())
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
					v.Metadata["module_id"] != "ats-squid-release" || v.Metadata["verdict"] != "unknown" ||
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
					"product":               tc.wantProduct,
					"observed_release":      tc.wantObserved,
					"release_provenance":    tc.wantProvenance,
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
					t.Errorf("unexpectedly flagged %s for %s %s", forbidden, tc.wantProduct, tc.wantObserved)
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

	t.Run("forged target product and version facts cannot manufacture positive", func(t *testing.T) {
		var hits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			w.Header().Set("Server", "nginx/1.24.0")
			w.WriteHeader(http.StatusOK)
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
					Service:  "http-proxy",
					Product:  "Apache Traffic Server",
					Version:  "9.0.1",
				}},
			},
			scribe.Selection{
				IDs: []string{"ats-squid-release"},
				PolicyArgs: scribe.ProfilePolicyArgs{
					"ats-squid-release": {
						"endpoint_ip":   json.RawMessage(`"127.0.0.1"`),
						"endpoint_port": json.RawMessage(fmt.Sprintf("%d", port)),
						"product":       json.RawMessage(`"ats"`),
					},
				},
			},
		)
		if err != nil {
			t.Fatal(err)
		}
		if summary.Failed != 0 || len(summary.Failures) != 0 || summary.Completed != 1 || len(records) != 0 {
			t.Fatalf("unexpected RunForHost result on forged target facts: summary=%+v records=%+v", summary, records)
		}
		if hits.Load() != 1 {
			t.Fatalf("expected 1 HTTP GET, got %d", hits.Load())
		}
	})

	t.Run("forged Squid target facts without attestation perform 0 dials", func(t *testing.T) {
		var hits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			w.Header().Set("Server", "squid/3.5.1")
			w.WriteHeader(http.StatusOK)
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
					Service:  "squid-http",
					Product:  "Squid",
					Version:  "3.5.1",
				}},
			},
			scribe.Selection{
				IDs: []string{"ats-squid-release"},
				PolicyArgs: scribe.ProfilePolicyArgs{
					"ats-squid-release": {
						"endpoint_ip":   json.RawMessage(`"127.0.0.1"`),
						"endpoint_port": json.RawMessage(fmt.Sprintf("%d", port)),
						"product":       json.RawMessage(`"squid"`),
					},
				},
			},
		)
		if err != nil {
			t.Fatal(err)
		}
		if summary.Failed != 0 || len(summary.Failures) != 0 || summary.Completed != 1 || len(records) != 0 {
			t.Fatalf("unexpected RunForHost result on unattested Squid: summary=%+v records=%+v", summary, records)
		}
		if hits.Load() != 0 {
			t.Fatalf("expected 0 dials on unattested Squid, got %d", hits.Load())
		}
	})
}

func TestATSSquidReleaseFailClosed(t *testing.T) {
	ctx := context.Background()
	t.Setenv("SIRIUS_API_KEY", "fixture-key")
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	catalog := scribe.NewCatalog(os.Getenv("ATS_SQUID_RELEASE_REPO"), nil)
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
		w.Header().Set("Server", "ATS/9.0.1")
		w.Header().Set("X-Squid-Release", "Squid/6.9")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())

	for _, tc := range []struct {
		name string
		args map[string]json.RawMessage
	}{
		{
			name: "ats",
			args: map[string]json.RawMessage{
				"endpoint_ip":   json.RawMessage(`"127.0.0.1"`),
				"endpoint_port": json.RawMessage(fmt.Sprintf("%d", port)),
				"product":       json.RawMessage(`"ats"`),
			},
		},
		{
			name: "squid attested",
			args: map[string]json.RawMessage{
				"endpoint_ip":                 json.RawMessage(`"127.0.0.1"`),
				"endpoint_port":               json.RawMessage(fmt.Sprintf("%d", port)),
				"product":                     json.RawMessage(`"squid"`),
				"proxy_release_header":        json.RawMessage(`"X-Squid-Release"`),
				"attest_proxy_release_header": json.RawMessage(`true`),
			},
		},
		{
			name: "squid unattested",
			args: map[string]json.RawMessage{
				"endpoint_ip":   json.RawMessage(`"127.0.0.1"`),
				"endpoint_port": json.RawMessage(fmt.Sprintf("%d", port)),
				"product":       json.RawMessage(`"squid"`),
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			records, summary, err := runner.RunForHost(
				ctx,
				scribe.HostFacts{
					IP:    "127.0.0.1",
					Ports: []scribe.PortFact{{Port: port, Protocol: "tcp", State: "open", Service: "http-proxy"}},
				},
				scribe.Selection{
					IDs: []string{"ats-squid-release"},
					PolicyArgs: scribe.ProfilePolicyArgs{
						"ats-squid-release": tc.args,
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
		})
	}

	kv := &fakeKVStore{data: map[string]string{"scan:ats-squid-fc": encodeTestScan(t, activeTestScan("ats-squid-fc", 1))}}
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

	logger := &atsSquidFixtureLogger{}
	sm := &ScanManager{
		ctx: ctx, currentScanID: "ats-squid-fc", apiBaseURL: api.URL, apiHTTPClient: api.Client(),
		scanUpdater: &ScanUpdater{kvStore: kv, keyed: true}, kvStore: kv, logger: logger,
		scribe: &scribeRuntime{catalog: catalog, runner: runner},
	}

	var profile Template
	raw := fmt.Appendf(nil, `{
		"id":"ats-squid-fc","name":"ATS Squid fail-closed","type":"custom",
		"enabled_scripts":["scribe:ats-squid-release"],
		"scan_options":{"scan_types":["vulnerability"]},
		"scribe_policy_args":{"ats-squid-release":{
			"endpoint_ip":"127.0.0.1","endpoint_port":%d,"product":"ats"}}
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
		{Number: port, Protocol: "tcp", State: "open", ServiceName: "http-proxy"},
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
