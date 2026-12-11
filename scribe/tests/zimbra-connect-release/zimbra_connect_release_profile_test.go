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
	sdk "github.com/SiriusScan/scribe"
	"github.com/SiriusScan/scribe/runtime/lua54"
)

type zimbraConnectFixtureLogger struct {
	memoryScanLogger
	mu      sync.Mutex
	results []map[string]any
}

func (l *zimbraConnectFixtureLogger) LogToolExecution(_ string, _ string, _ string, _ time.Duration, _ bool, result map[string]any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.results = append(l.results, result)
}

func (l *zimbraConnectFixtureLogger) lastScribeResult() map[string]any {
	l.mu.Lock()
	defer l.mu.Unlock()
	for i := len(l.results) - 1; i >= 0; i-- {
		if _, ok := l.results[i]["completed"]; ok {
			return l.results[i]
		}
	}
	return nil
}

func TestZimbraConnectReleaseSavedProfile(t *testing.T) {
	ctx := context.Background()
	t.Setenv("SIRIUS_API_KEY", "fixture-key")
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	catalog := scribe.NewCatalog(os.Getenv("ZIMBRA_CONNECT_RELEASE_REPO"), nil)
	if err := catalog.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()

	allAdobeCVEs := []string{
		"CVE-2021-40719", "CVE-2018-19718", "CVE-2018-12804",
		"CVE-2018-4923", "CVE-2018-4994", "CVE-2017-11291",
	}

	cvesZimbra8815P0 := []string{
		"CVE-2024-45519", "CVE-2022-27924", "CVE-2025-25065", "CVE-2026-73570",
		"CVE-2023-29381", "CVE-2023-29382", "CVE-2023-38750", "CVE-2022-37041",
		"CVE-2022-37042", "CVE-2022-41352", "CVE-2021-35209", "CVE-2020-7796",
	}
	cvesZimbra8815P311 := []string{
		"CVE-2024-45519", "CVE-2025-25065", "CVE-2026-73570",
		"CVE-2023-29381", "CVE-2023-29382", "CVE-2023-38750",
		"CVE-2022-37042", "CVE-2022-41352",
	}
	cvesZimbra8815P40 := []string{
		"CVE-2024-45519", "CVE-2025-25065", "CVE-2026-73570", "CVE-2023-38750",
	}
	cvesZimbra8815P46 := []string{
		"CVE-2025-25065", "CVE-2026-73570",
	}
	cvesZimbra8814 := []string{
		"CVE-2024-45519", "CVE-2025-25065", "CVE-2026-73570",
		"CVE-2023-38750", "CVE-2021-35209", "CVE-2020-7796",
	}
	cvesZimbra8711P8 := []string{
		"CVE-2024-45519", "CVE-2025-25065", "CVE-2026-73570",
		"CVE-2019-6980", "CVE-2019-9621", "CVE-2020-7796",
	}
	cvesZimbra8711P9 := []string{
		"CVE-2024-45519", "CVE-2025-25065", "CVE-2026-73570",
		"CVE-2019-9621", "CVE-2020-7796",
	}
	cvesZimbra860P12 := []string{
		"CVE-2024-45519", "CVE-2025-25065", "CVE-2026-73570",
		"CVE-2019-9621", "CVE-2020-7796",
	}
	cvesZimbra860P13 := []string{
		"CVE-2024-45519", "CVE-2025-25065", "CVE-2026-73570", "CVE-2020-7796",
	}

	boolPtr := func(b bool) *bool { return &b }

	for _, tc := range []struct {
		name              string
		product           string
		pathArg           string
		wantURI           string
		status            int
		contentType       string
		headers           map[string]string
		body              string
		wrongPort         bool
		forged            bool
		invalidArg        bool
		wantCVEs          []string
		forbiddenCVEs     []string
		wantProductLabel  string
		wantObserved      string
		wantPatchObserved *bool
	}{
		// ---- Zimbra Collaboration positive & boundary cases ----
		{
			name:        "zimbra clean patched 10.1.20",
			product:     "zimbra",
			wantURI:     "/",
			status:      http.StatusOK,
			contentType: "text/html; charset=utf-8",
			body:        `<html><head><title>Zimbra Web Client Sign In</title></head><body>Zimbra Collaboration 10.1.20</body></html>`,
		},
		{
			name:              "zimbra 10.1.19 matches only CVE-2026-73570 behind ubuntu nginx proxy",
			product:           "zimbra",
			wantURI:           "/",
			status:            http.StatusOK,
			contentType:       "text/html; charset=utf-8",
			headers:           map[string]string{"Server": "nginx/1.24.0 (Ubuntu)"},
			body:              `<html><head><title>Zimbra Web Client Sign In</title></head><body>Zimbra Collaboration 10.1.19</body></html>`,
			wantCVEs:          []string{"CVE-2026-73570"},
			forbiddenCVEs:     []string{"CVE-2025-25065", "CVE-2024-45519"},
			wantProductLabel:  "Zimbra Collaboration",
			wantObserved:      "10.1.19.0",
			wantPatchObserved: boolPtr(false),
		},
		{
			name:              "zimbra 10.1.0 via Zimbra_Release matches 3 CVEs",
			product:           "zimbra",
			wantURI:           "/",
			status:            http.StatusOK,
			contentType:       "text/html",
			body:              `<html><head><meta name="Zimbra_Release" content="10.1.0"/></head><body>Zimbra Web Client</body></html>`,
			wantCVEs:          []string{"CVE-2024-45519", "CVE-2025-25065", "CVE-2026-73570"},
			forbiddenCVEs:     []string{"CVE-2023-38750"},
			wantProductLabel:  "Zimbra Collaboration",
			wantObserved:      "10.1.0.0",
			wantPatchObserved: boolPtr(false),
		},
		{
			name:              "zimbra 10.0.1 matches 4 CVEs including CVE-2023-38750",
			product:           "zimbra",
			wantURI:           "/",
			status:            http.StatusOK,
			contentType:       "text/html",
			body:              `<html><head><title>Zimbra Web Client</title></head><body>Zimbra Collaboration 10.0.1</body></html>`,
			wantCVEs:          []string{"CVE-2024-45519", "CVE-2025-25065", "CVE-2026-73570", "CVE-2023-38750"},
			wantProductLabel:  "Zimbra Collaboration",
			wantObserved:      "10.0.1.0",
			wantPatchObserved: boolPtr(false),
		},
		{
			name:              "zimbra 10.0.9 excludes CVE-2024-45519 and CVE-2023-38750",
			product:           "zimbra",
			wantURI:           "/",
			status:            http.StatusOK,
			contentType:       "text/html",
			body:              `<html><body>Zimbra Collaboration 10.0.9</body></html>`,
			wantCVEs:          []string{"CVE-2025-25065", "CVE-2026-73570"},
			forbiddenCVEs:     []string{"CVE-2024-45519", "CVE-2023-38750"},
			wantProductLabel:  "Zimbra Collaboration",
			wantObserved:      "10.0.9.0",
			wantPatchObserved: boolPtr(false),
		},
		{
			name:              "zimbra 8.8.15_P46 excludes CVE-2024-45519",
			product:           "zimbra",
			wantURI:           "/",
			status:            http.StatusOK,
			contentType:       "text/html",
			body:              `<html><body>Zimbra Collaboration 8.8.15_P46</body></html>`,
			wantCVEs:          cvesZimbra8815P46,
			forbiddenCVEs:     []string{"CVE-2024-45519", "CVE-2023-38750", "CVE-2023-29381", "CVE-2023-29382"},
			wantProductLabel:  "Zimbra Collaboration",
			wantObserved:      "8.8.15.46",
			wantPatchObserved: boolPtr(true),
		},
		{
			name:              "zimbra 8.8.15_P40 matches 4 CVEs",
			product:           "zimbra",
			wantURI:           "/",
			status:            http.StatusOK,
			contentType:       "text/html",
			body:              `<html><head><title>Zimbra Web Client</title></head><body>Zimbra Collaboration 8.8.15_P40</body></html>`,
			wantCVEs:          cvesZimbra8815P40,
			forbiddenCVEs:     []string{"CVE-2023-29381", "CVE-2023-29382", "CVE-2022-41352", "CVE-2022-37042", "CVE-2022-27924"},
			wantProductLabel:  "Zimbra Collaboration",
			wantObserved:      "8.8.15.40",
			wantPatchObserved: boolPtr(true),
		},
		{
			name:              "zimbra 8.8.15 Patch 40 space syntax matches 4 CVEs",
			product:           "zimbra",
			wantURI:           "/",
			status:            http.StatusOK,
			contentType:       "text/html",
			body:              `<html><body>Zimbra Collaboration 8.8.15 Patch 40</body></html>`,
			wantCVEs:          cvesZimbra8815P40,
			wantProductLabel:  "Zimbra Collaboration",
			wantObserved:      "8.8.15.40",
			wantPatchObserved: boolPtr(true),
		},
		{
			name:              "zimbra 8.8.15_P31.1 via ZmSettings custom path excludes CVE-2022-27924",
			product:           "zimbra",
			pathArg:           "/zimbra",
			wantURI:           "/zimbra",
			status:            http.StatusOK,
			contentType:       "text/html",
			body:              `<html><script>ZmSettings.register("CLIENT_VERSION", {type:"string"}); var CLIENT_VERSION = "8.8.15_GA_4581_P31.1";</script></html>`,
			wantCVEs:          cvesZimbra8815P311,
			forbiddenCVEs:     []string{"CVE-2022-27924", "CVE-2022-37041", "CVE-2021-35209", "CVE-2020-7796"},
			wantProductLabel:  "Zimbra Collaboration",
			wantObserved:      "8.8.15.31.1",
			wantPatchObserved: boolPtr(true),
		},
		{
			name:              "zimbra explicit 8.8.15_P0 matches all 12 8.8.15 CVEs including CVE-2022-37041",
			product:           "zimbra",
			wantURI:           "/",
			status:            http.StatusOK,
			contentType:       "text/html",
			body:              `<html><body>Zimbra Collaboration 8.8.15_P0</body></html>`,
			wantCVEs:          cvesZimbra8815P0,
			wantProductLabel:  "Zimbra Collaboration",
			wantObserved:      "8.8.15.0",
			wantPatchObserved: boolPtr(true),
		},
		{
			name:              "zimbra 9.0.0_P33 matches 4 CVEs including CVE-2023-38750",
			product:           "zimbra",
			wantURI:           "/",
			status:            http.StatusOK,
			contentType:       "text/html",
			body:              `<html><body>Zimbra_Release: 9.0.0_P33</body></html>`,
			wantCVEs:          []string{"CVE-2024-45519", "CVE-2025-25065", "CVE-2026-73570", "CVE-2023-38750"},
			forbiddenCVEs:     []string{"CVE-2023-29381", "CVE-2023-29382", "CVE-2022-37041"},
			wantProductLabel:  "Zimbra Collaboration",
			wantObserved:      "9.0.0.33",
			wantPatchObserved: boolPtr(true),
		},
		{
			name:              "zimbra 9.0.0_P34 excludes CVE-2023-38750",
			product:           "zimbra",
			wantURI:           "/",
			status:            http.StatusOK,
			contentType:       "text/html",
			body:              `<html><body>Zimbra_Release: 9.0.0_P34</body></html>`,
			wantCVEs:          []string{"CVE-2024-45519", "CVE-2025-25065", "CVE-2026-73570"},
			forbiddenCVEs:     []string{"CVE-2023-38750"},
			wantProductLabel:  "Zimbra Collaboration",
			wantObserved:      "9.0.0.34",
			wantPatchObserved: boolPtr(true),
		},
		{
			name:              "zimbra bare 8.8.14 below 8.8.15 evaluates cleanly without patch suffix",
			product:           "zimbra",
			wantURI:           "/",
			status:            http.StatusOK,
			contentType:       "text/html",
			body:              `<html><body>Zimbra Collaboration 8.8.14</body></html>`,
			wantCVEs:          cvesZimbra8814,
			forbiddenCVEs:     []string{"CVE-2022-27924", "CVE-2022-37041", "CVE-2022-37042", "CVE-2022-41352"},
			wantProductLabel:  "Zimbra Collaboration",
			wantObserved:      "8.8.14.0",
			wantPatchObserved: boolPtr(false),
		},
		{
			name:              "zimbra 8.7.11_P8 matches CVE-2019-6980 and CVE-2019-9621",
			product:           "zimbra",
			wantURI:           "/",
			status:            http.StatusOK,
			contentType:       "text/html",
			body:              `<html><body>Zimbra Collaboration 8.7.11_P8</body></html>`,
			wantCVEs:          cvesZimbra8711P8,
			wantProductLabel:  "Zimbra Collaboration",
			wantObserved:      "8.7.11.8",
			wantPatchObserved: boolPtr(true),
		},
		{
			name:              "zimbra 8.7.11_P9 excludes CVE-2019-6980 while keeping CVE-2019-9621",
			product:           "zimbra",
			wantURI:           "/",
			status:            http.StatusOK,
			contentType:       "text/html",
			body:              `<html><body>Zimbra Collaboration 8.7.11_P9</body></html>`,
			wantCVEs:          cvesZimbra8711P9,
			forbiddenCVEs:     []string{"CVE-2019-6980"},
			wantProductLabel:  "Zimbra Collaboration",
			wantObserved:      "8.7.11.9",
			wantPatchObserved: boolPtr(true),
		},
		{
			name:              "zimbra 8.6.0_P12 matches CVE-2019-9621",
			product:           "zimbra",
			wantURI:           "/",
			status:            http.StatusOK,
			contentType:       "text/html",
			body:              `<html><body>Zimbra Collaboration 8.6.0_P12</body></html>`,
			wantCVEs:          cvesZimbra860P12,
			wantProductLabel:  "Zimbra Collaboration",
			wantObserved:      "8.6.0.12",
			wantPatchObserved: boolPtr(true),
		},
		{
			name:              "zimbra 8.6.0_P13 excludes CVE-2019-9621",
			product:           "zimbra",
			wantURI:           "/",
			status:            http.StatusOK,
			contentType:       "text/html",
			body:              `<html><body>Zimbra Collaboration 8.6.0_P13</body></html>`,
			wantCVEs:          cvesZimbra860P13,
			forbiddenCVEs:     []string{"CVE-2019-9621"},
			wantProductLabel:  "Zimbra Collaboration",
			wantObserved:      "8.6.0.13",
			wantPatchObserved: boolPtr(true),
		},
		{
			name:              "zimbra branch refined by explicit patch on same page",
			product:           "zimbra",
			wantURI:           "/",
			status:            http.StatusOK,
			contentType:       "text/html",
			body:              `<html><head><title>Zimbra Collaboration 8.8.15</title></head><body>Zimbra_Release: 8.8.15_P40</body></html>`,
			wantCVEs:          cvesZimbra8815P40,
			wantProductLabel:  "Zimbra Collaboration",
			wantObserved:      "8.8.15.40",
			wantPatchObserved: boolPtr(true),
		},

		// ---- Zimbra CRITICAL HONESTY RULE & fail-closed cases ----
		{
			name:        "zimbra bare 8.8.15 without patch fails closed",
			product:     "zimbra",
			wantURI:     "/",
			status:      http.StatusOK,
			contentType: "text/html",
			body:        `<html><head><title>Zimbra Web Client</title></head><body>Zimbra Collaboration 8.8.15</body></html>`,
		},
		{
			name:        "zimbra bare 9.0.0 without patch fails closed",
			product:     "zimbra",
			wantURI:     "/",
			status:      http.StatusOK,
			contentType: "text/html",
			body:        `<html><body>Zimbra Web Client 9.0.0</body></html>`,
		},
		{
			name:        "zimbra 8.8.15 GA build without patch fails closed",
			product:     "zimbra",
			wantURI:     "/",
			status:      http.StatusOK,
			contentType: "text/html",
			body:        `<html><body>Zimbra_Release: 8.8.15_GA_4581.FOSS</body></html>`,
		},
		{
			name:        "zimbra bare 8.7.11 without patch fails closed",
			product:     "zimbra",
			wantURI:     "/",
			status:      http.StatusOK,
			contentType: "text/html",
			body:        `<html><body>Zimbra Collaboration 8.7.11</body></html>`,
		},
		{
			name:        "zimbra unattributed page rejected",
			product:     "zimbra",
			wantURI:     "/",
			status:      http.StatusOK,
			contentType: "text/html",
			body:        `<html><body>Release 8.8.15_P40</body></html>`,
		},
		{
			name:        "zimbra login page without version ignores jquery version",
			product:     "zimbra",
			wantURI:     "/",
			status:      http.StatusOK,
			contentType: "text/html",
			body:        `<html><head><title>Zimbra Web Client Sign In</title><script src="/js/jquery-3.6.0.min.js"></script></head><body>Sign in</body></html>`,
		},
		{
			name:        "zimbra conflicting versions rejected",
			product:     "zimbra",
			wantURI:     "/",
			status:      http.StatusOK,
			contentType: "text/html",
			body:        `<html><body>Zimbra Collaboration 8.8.15_P40<br/>Zimbra_Release: 8.8.15_P46</body></html>`,
		},
		{
			name:        "zimbra prerelease rejected",
			product:     "zimbra",
			wantURI:     "/",
			status:      http.StatusOK,
			contentType: "text/html",
			body:        `<html><body>Zimbra Collaboration 10.1.19-rc1</body></html>`,
		},
		{
			name:        "zimbra downstream dfsg backport rejected",
			product:     "zimbra",
			wantURI:     "/",
			status:      http.StatusOK,
			contentType: "text/html",
			body:        `<html><body>Zimbra Collaboration 8.8.15_P40+dfsg</body></html>`,
		},
		{
			name:        "zimbra carbonio fork rejected",
			product:     "zimbra",
			wantURI:     "/",
			status:      http.StatusOK,
			contentType: "text/html",
			body:        `<html><body>Carbonio Zimbra Collaboration 10.1.19</body></html>`,
		},
		{
			name:        "zimbra HTTP 401 rejected",
			product:     "zimbra",
			wantURI:     "/",
			status:      http.StatusUnauthorized,
			contentType: "text/html",
			body:        `<html><body>Zimbra Collaboration 8.8.15_P40</body></html>`,
		},
		{
			name:        "zimbra HTTP 403 rejected",
			product:     "zimbra",
			wantURI:     "/",
			status:      http.StatusForbidden,
			contentType: "text/html",
			body:        `<html><body>Zimbra Collaboration 8.8.15_P40</body></html>`,
		},
		{
			name:        "zimbra HTTP 302 redirect rejected",
			product:     "zimbra",
			wantURI:     "/",
			status:      http.StatusFound,
			contentType: "text/html",
			headers:     map[string]string{"Location": "/login"},
			body:        `<html><body>Zimbra Collaboration 8.8.15_P40</body></html>`,
		},
		{
			name:        "zimbra truncated oversized body rejected",
			product:     "zimbra",
			wantURI:     "/",
			status:      http.StatusOK,
			contentType: "text/html",
			body:        `<html><body>Zimbra Collaboration 8.8.15_P40` + strings.Repeat("<!-- pad -->\n", 66000) + `</body></html>`,
		},

		// ---- Adobe Connect positive & boundary cases ----
		{
			name:        "adobe connect clean patched 11.2.4",
			product:     "adobe_connect",
			wantURI:     "/api/xml?action=common-info",
			status:      http.StatusOK,
			contentType: "text/xml; charset=utf-8",
			body:        `<?xml version="1.0" encoding="utf-8"?><results><status code="ok"/><common locale="en" time-zone-id="35"><cookie>breeztest123</cookie><version>11.2.4</version></common></results>`,
		},
		{
			name:             "adobe connect 11.2.3 matches only CVE-2021-40719",
			product:          "adobe_connect",
			wantURI:          "/api/xml?action=common-info",
			status:           http.StatusOK,
			contentType:      "text/xml; charset=utf-8",
			body:             `<?xml version="1.0" encoding="utf-8"?><results><status code="ok"/><common locale="en"><cookie>breeztest123</cookie><version>11.2.3</version></common></results>`,
			wantCVEs:         []string{"CVE-2021-40719"},
			forbiddenCVEs:    []string{"CVE-2018-19718", "CVE-2018-12804", "CVE-2018-4923", "CVE-2018-4994", "CVE-2017-11291"},
			wantProductLabel: "Adobe Connect",
			wantObserved:     "11.2.3",
		},
		{
			name:             "adobe connect 9.8.1 custom path with common-info tag matches 2 CVEs",
			product:          "adobe_connect",
			pathArg:          "/connect/api/xml",
			wantURI:          "/connect/api/xml?action=common-info",
			status:           http.StatusOK,
			contentType:      "application/xml",
			body:             `<?xml version="1.0" encoding="utf-8"?><results><status code="ok"/><common-info><version>9.8.1</version></common-info></results>`,
			wantCVEs:         []string{"CVE-2021-40719", "CVE-2018-19718"},
			forbiddenCVEs:    []string{"CVE-2018-12804", "CVE-2018-4994"},
			wantProductLabel: "Adobe Connect",
			wantObserved:     "9.8.1",
		},
		{
			name:             "adobe connect 9.7.5 matches 4 CVEs excluding CVE-2018-4923 and CVE-2017-11291",
			product:          "adobe_connect",
			wantURI:          "/api/xml?action=common-info",
			status:           http.StatusOK,
			contentType:      "text/xml",
			body:             `<results><status code="ok"/><common locale="en"><cookie>breezabc</cookie><version>9.7.5</version></common></results>`,
			wantCVEs:         []string{"CVE-2021-40719", "CVE-2018-19718", "CVE-2018-12804", "CVE-2018-4994"},
			forbiddenCVEs:    []string{"CVE-2018-4923", "CVE-2017-11291"},
			wantProductLabel: "Adobe Connect",
			wantObserved:     "9.7.5",
		},
		{
			name:             "adobe connect 9.7.0 matches 5 CVEs including CVE-2018-4923",
			product:          "adobe_connect",
			wantURI:          "/api/xml?action=common-info",
			status:           http.StatusOK,
			contentType:      "text/xml",
			body:             `<results><status code="ok"/><common locale="en"><cookie>breezabc</cookie><version>9.7.0</version></common></results>`,
			wantCVEs:         []string{"CVE-2021-40719", "CVE-2018-19718", "CVE-2018-12804", "CVE-2018-4923", "CVE-2018-4994"},
			forbiddenCVEs:    []string{"CVE-2017-11291"},
			wantProductLabel: "Adobe Connect",
			wantObserved:     "9.7.0",
		},
		{
			name:             "adobe connect 9.6.2 matches all 6 CVEs",
			product:          "adobe_connect",
			wantURI:          "/api/xml?action=common-info",
			status:           http.StatusOK,
			contentType:      "text/xml",
			body:             `<results><status code="ok"/><common locale="en"><cookie>breezabc</cookie><version>9.6.2</version></common></results>`,
			wantCVEs:         allAdobeCVEs,
			wantProductLabel: "Adobe Connect",
			wantObserved:     "9.6.2",
		},

		// ---- Adobe Connect negative & fail-closed cases ----
		{
			name:        "adobe connect HTML login page rejected",
			product:     "adobe_connect",
			wantURI:     "/api/xml?action=common-info",
			status:      http.StatusOK,
			contentType: "text/html; charset=utf-8",
			body:        `<html><body><results><status code="ok"/><common-info><version>9.6.2</version></common-info></results></body></html>`,
		},
		{
			name:        "adobe connect HTTP 302 redirect rejected",
			product:     "adobe_connect",
			wantURI:     "/api/xml?action=common-info",
			status:      http.StatusFound,
			contentType: "text/xml",
			headers:     map[string]string{"Location": "/system/login"},
			body:        `<results><status code="ok"/><common-info><version>9.6.2</version></common-info></results>`,
		},
		{
			name:        "adobe connect generic non-Adobe XML rejected",
			product:     "adobe_connect",
			wantURI:     "/api/xml?action=common-info",
			status:      http.StatusOK,
			contentType: "text/xml",
			body:        `<?xml version="1.0"?><results><status code="ok"/><version>9.6.2</version></results>`,
		},
		{
			name:        "adobe connect status not ok rejected",
			product:     "adobe_connect",
			wantURI:     "/api/xml?action=common-info",
			status:      http.StatusOK,
			contentType: "text/xml",
			body:        `<results><status code="no-access"/><common-info><version>9.6.2</version></common-info></results>`,
		},
		{
			name:        "adobe connect non-3-part version rejected",
			product:     "adobe_connect",
			wantURI:     "/api/xml?action=common-info",
			status:      http.StatusOK,
			contentType: "text/xml",
			body:        `<results><status code="ok"/><common-info><version>9.7</version></common-info></results>`,
		},
		{
			name:        "adobe connect prerelease version rejected",
			product:     "adobe_connect",
			wantURI:     "/api/xml?action=common-info",
			status:      http.StatusOK,
			contentType: "text/xml",
			body:        `<results><status code="ok"/><common-info><version>11.2.3-rc1</version></common-info></results>`,
		},
		{
			name:        "adobe connect backport version rejected",
			product:     "adobe_connect",
			wantURI:     "/api/xml?action=common-info",
			status:      http.StatusOK,
			contentType: "text/xml",
			body:        `<results><status code="ok"/><common-info><version>11.2.3+dfsg</version></common-info></results>`,
		},
		{
			name:        "adobe connect HTTP 403 rejected",
			product:     "adobe_connect",
			wantURI:     "/api/xml?action=common-info",
			status:      http.StatusForbidden,
			contentType: "text/xml",
			body:        `<results><status code="ok"/><common-info><version>9.6.2</version></common-info></results>`,
		},

		// ---- Admission & rule guard cases ----
		{
			name:      "wrong endpoint port skipped before dial",
			product:   "zimbra",
			wrongPort: true,
		},
		{
			name:       "query string in path rejected at admission",
			product:    "adobe_connect",
			pathArg:    "/api/xml?action=common-info",
			invalidArg: true,
		},
		{
			name:       "invalid product rejected at admission",
			product:    "exchange",
			invalidArg: true,
		},
		{
			name:    "forged profile args rejected at admission",
			product: "zimbra",
			forged:  true,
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
				w.Header().Set("Content-Type", "text/html")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`<html><body>Zimbra Collaboration 8.8.15_P0</body></html>`))
			}))
			defer decoy.Close()
			du, _ := url.Parse(decoy.URL)
			decoyPort, _ := strconv.Atoi(du.Port())

			kv := &fakeKVStore{data: map[string]string{"scan:zc-rel": encodeTestScan(t, activeTestScan("zc-rel", 1))}}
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

			logger := &zimbraConnectFixtureLogger{}
			manager := &ScanManager{
				ctx: ctx, currentScanID: "zc-rel", apiBaseURL: api.URL, apiHTTPClient: api.Client(),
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
				extra += `,"version":"8.8.15_P0","review":true`
			}

			var profile Template
			raw := fmt.Appendf(nil, `{
				"id":"zc-rel","name":"Zimbra and Adobe Connect release review","type":"custom",
				"enabled_scripts":["scribe:zimbra-connect-release"],
				"scan_options":{"scan_types":["vulnerability"]},
				"scribe_policy_args":{"zimbra-connect-release":{
					"endpoint_ip":"127.0.0.1","endpoint_port":%d,"product":%q%s}}
			}`, selectedPort, tc.product, extra)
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
			if tc.invalidArg {
				if err == nil {
					t.Fatalf("expected invalid argument to be rejected at admission")
				}
				if hits.Load() != 0 || decoyHits.Load() != 0 {
					t.Fatalf("unexpected dial on invalid argument")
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
				t.Fatalf("decoy server received %d unexpected hits", decoyHits.Load())
			}
			if tc.wrongPort {
				if hits.Load() != 0 {
					t.Fatalf("expected 0 hits on wrongPort, got %d", hits.Load())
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
					v.Metadata["module_id"] != "zimbra-connect-release" || v.Metadata["verdict"] != "unknown" ||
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
					"product":               tc.wantProductLabel,
					"observed_release":      tc.wantObserved,
					"match_outcome":         "unknown",
					"match_reason":          "prerequisites_unverified",
					"exploitation_verified": false,
					"backport_risk":         false,
				}
				if tc.wantPatchObserved != nil {
					wantFM["patch_observed"] = *tc.wantPatchObserved
				}
				if !reflect.DeepEqual(v.Metadata["finding_metadata"], wantFM) {
					t.Errorf("%s finding_metadata = %#v, want %#v", v.VID, v.Metadata["finding_metadata"], wantFM)
				}
			}

			for _, forbidden := range tc.forbiddenCVEs {
				if _, exists := gotByVID["SIRIUS-REVIEW-"+forbidden]; exists {
					t.Errorf("unexpectedly flagged %s for %s %s", forbidden, tc.wantProductLabel, tc.wantObserved)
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

	t.Run("direct runtime checks bare Zimbra patch_level_unobserved and clean not_vulnerable verdicts", func(t *testing.T) {
		module, ok := catalog.Lookup("zimbra-connect-release")
		if !ok {
			t.Fatal("zimbra-connect-release not found in catalog")
		}
		httpClient, err := scribe.NewHTTPClient(scribe.HTTPOptions{})
		if err != nil {
			t.Fatal(err)
		}
		defer httpClient.Close()
		luaRT, err := lua54.NewNative(lua54.Options{
			Functions: scribe.Functions(httpClient),
		})
		if err != nil {
			t.Fatal(err)
		}

		for _, tc := range []struct {
			name         string
			product      string
			contentType  string
			body         string
			wantVerdict  sdk.Verdict
			wantReason   string
			wantFindings int
		}{
			{
				name:        "bare zimbra 8.8.15 returns unknown with patch_level_unobserved",
				product:     "zimbra",
				contentType: "text/html",
				body:        `<html><body>Zimbra Collaboration 8.8.15</body></html>`,
				wantVerdict: sdk.Unknown,
				wantReason:  "patch_level_unobserved",
			},
			{
				name:        "bare zimbra 9.0.0 returns unknown with patch_level_unobserved",
				product:     "zimbra",
				contentType: "text/html",
				body:        `<html><body>Zimbra Web Client 9.0.0</body></html>`,
				wantVerdict: sdk.Unknown,
				wantReason:  "patch_level_unobserved",
			},
			{
				name:        "patched zimbra 10.1.20 returns not_vulnerable",
				product:     "zimbra",
				contentType: "text/html",
				body:        `<html><body>Zimbra Collaboration 10.1.20</body></html>`,
				wantVerdict: sdk.NotVulnerable,
			},
			{
				name:        "patched adobe connect 11.2.4 returns not_vulnerable",
				product:     "adobe_connect",
				contentType: "text/xml",
				body:        `<results><status code="ok"/><common-info><version>11.2.4</version></common-info></results>`,
				wantVerdict: sdk.NotVulnerable,
			},
			{
				name:         "zimbra 8.8.15 Patch 40 returns 4 findings",
				product:      "zimbra",
				contentType:  "text/html",
				body:         `<html><body>Zimbra Collaboration 8.8.15 Patch 40</body></html>`,
				wantVerdict:  sdk.Unknown,
				wantFindings: 4,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Content-Type", tc.contentType)
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write([]byte(tc.body))
				}))
				defer srv.Close()
				u, _ := url.Parse(srv.URL)
				port, _ := strconv.Atoi(u.Port())

				task := sdk.Task{
					Script: sdk.Script{
						ID:      module.ID,
						Dialect: sdk.Sirius,
						Source:  module.Source,
						Args: map[string]any{
							"endpoint_ip":   "127.0.0.1",
							"endpoint_port": int64(port),
							"product":       tc.product,
						},
					},
					Target:       scribe.Targets(scribe.HostFacts{IP: "127.0.0.1", Ports: []scribe.PortFact{{Port: port, Protocol: "tcp", State: "open", Service: "http"}}})[0],
					Capabilities: []string{"http.get"},
				}
				output, err := luaRT.Execute(ctx, task)
				if err != nil {
					t.Fatal(err)
				}
				if output.Skipped {
					t.Fatalf("unexpected skipped output: %+v", output)
				}
				if output.Verdict != tc.wantVerdict {
					t.Fatalf("verdict = %q, want %q (data=%#v)", output.Verdict, tc.wantVerdict, output.Data)
				}
				if len(output.Findings) != tc.wantFindings {
					t.Fatalf("findings = %d, want %d (data=%#v)", len(output.Findings), tc.wantFindings, output.Data)
				}
				data, _ := output.Data.(map[string]any)
				if tc.wantReason != "" && data["reason"] != tc.wantReason {
					t.Fatalf("data.reason = %#v, want %q (data=%#v)", data["reason"], tc.wantReason, data)
				}
				dataBytes, err := json.Marshal(data)
				if err != nil {
					t.Fatal(err)
				}
				if len(dataBytes) >= 4096 {
					t.Fatalf("data exceeded 4 KiB bound: %d bytes", len(dataBytes))
				}
			})
		}
	})

	t.Run("forged target product and version facts cannot manufacture positive", func(t *testing.T) {
		var hits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<html><head><title>Plain Web App</title></head></html>`))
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
					Service:  "http",
					Product:  "Zimbra Collaboration",
					Version:  "8.8.15_P0",
				}},
			},
			scribe.Selection{
				IDs: []string{"zimbra-connect-release"},
				PolicyArgs: scribe.ProfilePolicyArgs{
					"zimbra-connect-release": {
						"endpoint_ip":   json.RawMessage(`"127.0.0.1"`),
						"endpoint_port": json.RawMessage(fmt.Sprintf("%d", port)),
						"product":       json.RawMessage(`"zimbra"`),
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

	t.Run("direct RunForHost rejects query path and unknown product pre-dial", func(t *testing.T) {
		var hits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			w.Header().Set("Content-Type", "text/xml")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<results><status code="ok"/><common-info><version>9.6.2</version></common-info></results>`))
		}))
		defer srv.Close()
		u, _ := url.Parse(srv.URL)
		port, _ := strconv.Atoi(u.Port())

		for _, badArgs := range []map[string]json.RawMessage{
			{
				"endpoint_ip":   json.RawMessage(`"127.0.0.1"`),
				"endpoint_port": json.RawMessage(fmt.Sprintf("%d", port)),
				"product":       json.RawMessage(`"adobe_connect"`),
				"path":          json.RawMessage(`"/api/xml?action=common-info"`),
			},
			{
				"endpoint_ip":   json.RawMessage(`"127.0.0.1"`),
				"endpoint_port": json.RawMessage(fmt.Sprintf("%d", port)),
				"product":       json.RawMessage(`"unknown_product"`),
			},
		} {
			records, summary, err := runner.RunForHost(
				ctx,
				scribe.HostFacts{
					IP:    "127.0.0.1",
					Ports: []scribe.PortFact{{Port: port, Protocol: "tcp", State: "open", Service: "http"}},
				},
				scribe.Selection{
					IDs: []string{"zimbra-connect-release"},
					PolicyArgs: scribe.ProfilePolicyArgs{
						"zimbra-connect-release": badArgs,
					},
				},
			)
			if err == nil && (summary.Failed != 0 || len(summary.Failures) != 0 || len(records) != 0) {
				t.Fatalf("unexpected RunForHost result on invalid args: summary=%+v records=%+v", summary, records)
			}
		}
		if hits.Load() != 0 {
			t.Fatalf("expected 0 HTTP dials on invalid args, got %d", hits.Load())
		}
	})
}

func TestZimbraConnectReleaseFailClosed(t *testing.T) {
	ctx := context.Background()
	t.Setenv("SIRIUS_API_KEY", "fixture-key")
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	catalog := scribe.NewCatalog(os.Getenv("ZIMBRA_CONNECT_RELEASE_REPO"), nil)
	if err := catalog.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()

	for _, product := range []string{"zimbra", "adobe_connect"} {
		t.Run(product, func(t *testing.T) {
			var hits atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				if product == "zimbra" {
					w.Header().Set("Content-Type", "text/html")
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write([]byte(`<html><body>Zimbra Collaboration 8.8.15_P0</body></html>`))
				} else {
					w.Header().Set("Content-Type", "text/xml")
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write([]byte(`<results><status code="ok"/><common-info><version>9.6.2</version></common-info></results>`))
				}
			}))
			defer srv.Close()
			u, _ := url.Parse(srv.URL)
			port, _ := strconv.Atoi(u.Port())

			records, summary, err := runner.RunForHost(
				ctx,
				scribe.HostFacts{
					IP:    "127.0.0.1",
					Ports: []scribe.PortFact{{Port: port, Protocol: "tcp", State: "open", Service: "http"}},
				},
				scribe.Selection{
					IDs: []string{"zimbra-connect-release"},
					PolicyArgs: scribe.ProfilePolicyArgs{
						"zimbra-connect-release": {
							"endpoint_ip":   json.RawMessage(`"127.0.0.1"`),
							"endpoint_port": json.RawMessage(fmt.Sprintf("%d", port)),
							"product":       json.RawMessage(fmt.Sprintf("%q", product)),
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

			scanID := "zc-fc-" + product
			kv := &fakeKVStore{data: map[string]string{"scan:" + scanID: encodeTestScan(t, activeTestScan(scanID, 1))}}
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

			logger := &zimbraConnectFixtureLogger{}
			sm := &ScanManager{
				ctx: ctx, currentScanID: scanID, apiBaseURL: api.URL, apiHTTPClient: api.Client(),
				scanUpdater: &ScanUpdater{kvStore: kv, keyed: true}, kvStore: kv, logger: logger,
				scribe: &scribeRuntime{catalog: catalog, runner: runner},
			}

			var profile Template
			raw := fmt.Appendf(nil, `{
				"id":%q,"name":"Zimbra/Connect fail-closed","type":"custom",
				"enabled_scripts":["scribe:zimbra-connect-release"],
				"scan_options":{"scan_types":["vulnerability"]},
				"scribe_policy_args":{"zimbra-connect-release":{
					"endpoint_ip":"127.0.0.1","endpoint_port":%d,"product":%q}}
			}`, scanID, port, product)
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
				{Number: port, Protocol: "tcp", State: "open", ServiceName: "http"},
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
		})
	}
}
