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

type enterpriseWebFixtureLogger struct {
	memoryScanLogger
	mu      sync.Mutex
	results []map[string]any
}

func (l *enterpriseWebFixtureLogger) LogToolExecution(_ string, _ string, _ string, _ time.Duration, _ bool, result map[string]any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.results = append(l.results, result)
}

func (l *enterpriseWebFixtureLogger) lastScribeResult() map[string]any {
	l.mu.Lock()
	defer l.mu.Unlock()
	for i := len(l.results) - 1; i >= 0; i-- {
		if _, ok := l.results[i]["completed"]; ok {
			return l.results[i]
		}
	}
	return nil
}

func TestEnterpriseWebReleaseSavedProfile(t *testing.T) {
	ctx := context.Background()
	t.Setenv("SIRIUS_API_KEY", "fixture-key")
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	catalog := scribe.NewCatalog(os.Getenv("ENTERPRISE_WEB_RELEASE_REPO"), nil)
	if err := catalog.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()

	for _, tc := range []struct {
		name           string
		productArg     string
		pathArg        string
		wantURI        string
		status         int
		contentType    string
		headers        map[string]string
		body           string
		wrongPort      bool
		forged         bool
		invalidPath    bool
		invalidProduct bool
		wantCVEs       []string
		forbiddenCVEs  []string
		wantProduct    string
		wantObserved   string
		wantNormalized string
		wantSourceKind string
	}{
		// =================================================================
		// Nagios XI (10 advisories)
		// =================================================================
		{
			name:        "nagios_xi clean patched 2024R1.3 hidden input",
			productArg:  "nagios_xi",
			wantURI:     "/nagiosxi/login.php",
			status:      http.StatusOK,
			contentType: "text/html; charset=utf-8",
			body:        `<html><head><title>Login - Nagios XI</title></head><body><form><input type="hidden" name="version" value="2024R1.3"></form></body></html>`,
		},
		{
			name:        "nagios_xi clean patched 5.11.3 footer does not false-match CVE-2023-48082",
			productArg:  "nagios_xi",
			wantURI:     "/nagiosxi/login.php",
			status:      http.StatusOK,
			contentType: "text/html",
			body:        `<html><head><title>Nagios XI</title></head><body><footer>Nagios XI 5.11.3</footer></body></html>`,
		},
		{
			name:           "nagios_xi affected 2024R1.2.2 hidden input matches CVE-2024-54960",
			productArg:     "nagios_xi",
			wantURI:        "/nagiosxi/login.php",
			status:         http.StatusOK,
			contentType:    "text/html",
			body:           `<html><head><title>Login - Nagios XI</title></head><body><form><input name="version" value="2024R1.2.2" type="hidden"></form></body></html>`,
			wantCVEs:       []string{"CVE-2024-54960"},
			wantProduct:    "Nagios XI",
			wantObserved:   "2024R1.2.2",
			wantNormalized: "2024.1.2.2",
			wantSourceKind: "nagios_xi_hidden_input",
		},
		{
			name:           "nagios_xi affected 2024R1.0.1 matches CVE-2024-24401 and CVE-2024-24402",
			productArg:     "nagios_xi",
			wantURI:        "/nagiosxi/login.php",
			status:         http.StatusOK,
			contentType:    "text/html",
			body:           `<html><head><title>Nagios XI</title></head><body><input type="hidden" name="version" value="2024R1.0.1"></body></html>`,
			wantCVEs:       []string{"CVE-2024-24401", "CVE-2024-24402"},
			wantProduct:    "Nagios XI",
			wantObserved:   "2024R1.0.1",
			wantNormalized: "2024.1.0.1",
			wantSourceKind: "nagios_xi_hidden_input",
		},
		{
			name:           "nagios_xi affected 2014R1.3 footer matches CVE-2023-48082",
			productArg:     "nagios_xi",
			wantURI:        "/nagiosxi/login.php",
			status:         http.StatusOK,
			contentType:    "text/html",
			body:           `<html><head><title>Nagios XI</title></head><body><div class="footer">Nagios XI 2014R1.3</div></body></html>`,
			wantCVEs:       []string{"CVE-2023-48082"},
			wantProduct:    "Nagios XI",
			wantObserved:   "2014R1.3",
			wantNormalized: "2014.1.3",
			wantSourceKind: "nagios_xi_login_footer",
		},
		{
			name:           "nagios_xi affected 5.11.2 matches 3 advisories",
			productArg:     "nagios_xi",
			wantURI:        "/nagiosxi/login.php",
			status:         http.StatusOK,
			contentType:    "text/html",
			body:           `<html><head><title>Nagios XI</title></head><body><input type="hidden" name="version" value="5.11.2"></body></html>`,
			wantCVEs:       []string{"CVE-2023-48082", "CVE-2023-48084", "CVE-2023-48085"},
			forbiddenCVEs:  []string{"CVE-2021-36363", "CVE-2024-54960"},
			wantProduct:    "Nagios XI",
			wantObserved:   "5.11.2",
			wantNormalized: "5.11.2",
			wantSourceKind: "nagios_xi_hidden_input",
		},
		{
			name:           "nagios_xi affected 5.8.4 matches 7 advisories",
			productArg:     "nagios_xi",
			wantURI:        "/nagiosxi/login.php",
			status:         http.StatusOK,
			contentType:    "text/html",
			body:           `<html><head><title>Nagios XI</title></head><body><p>Nagios XI Version 5.8.4</p></body></html>`,
			wantCVEs:       []string{"CVE-2023-48082", "CVE-2023-48084", "CVE-2023-48085", "CVE-2021-36363", "CVE-2021-36365", "CVE-2021-37348", "CVE-2021-37350"},
			wantProduct:    "Nagios XI",
			wantObserved:   "5.8.4",
			wantNormalized: "5.8.4",
			wantSourceKind: "nagios_xi_login_footer",
		},
		{
			name:        "nagios_xi missing branding rejected",
			productArg:  "nagios_xi",
			wantURI:     "/nagiosxi/login.php",
			status:      http.StatusOK,
			contentType: "text/html",
			body:        `<html><head><title>Login</title></head><body><input type="hidden" name="version" value="2024R1.2.2"></body></html>`,
		},
		{
			name:        "nagios_xi prerelease rejected",
			productArg:  "nagios_xi",
			wantURI:     "/nagiosxi/login.php",
			status:      http.StatusOK,
			contentType: "text/html",
			body:        `<html><head><title>Nagios XI</title></head><body><input type="hidden" name="version" value="2024R1.2.2-rc1"></body></html>`,
		},
		{
			name:        "nagios_xi conflicting hidden input and footer rejected",
			productArg:  "nagios_xi",
			wantURI:     "/nagiosxi/login.php",
			status:      http.StatusOK,
			contentType: "text/html",
			body:        `<html><head><title>Nagios XI</title></head><body><input type="hidden" name="version" value="2024R1.2.2"><div>Nagios XI 2024R1.3</div></body></html>`,
		},

		// =================================================================
		// Oracle WebLogic Server (5 advisories)
		// =================================================================
		{
			name:        "weblogic clean 14.1.2.0.0",
			productArg:  "weblogic",
			wantURI:     "/console/login/LoginForm.jsp",
			status:      http.StatusOK,
			contentType: "text/html",
			body:        `<html><head><title>Oracle WebLogic Server Administration Console</title></head><body><p id="footerVersion">WebLogic Server Version: 14.1.2.0.0</p></body></html>`,
		},
		{
			name:           "weblogic affected 14.1.1.0.0 console HTML matches 2 advisories",
			productArg:     "weblogic",
			wantURI:        "/console/login/LoginForm.jsp",
			status:         http.StatusOK,
			contentType:    "text/html",
			body:           `<html><head><title>Oracle WebLogic Server Administration Console</title></head><body><p id="footerVersion">WebLogic Server Version: 14.1.1.0.0</p></body></html>`,
			wantCVEs:       []string{"CVE-2020-14750", "CVE-2020-14882"},
			forbiddenCVEs:  []string{"CVE-2020-2883", "CVE-2018-3191", "CVE-2018-3245"},
			wantProduct:    "Oracle WebLogic Server",
			wantObserved:   "14.1.1.0.0",
			wantNormalized: "14.1.1.0.0",
			wantSourceKind: "weblogic_console_login",
		},
		{
			name:           "weblogic affected 12.2.1.4.0 server header matches 3 advisories",
			productArg:     "weblogic",
			wantURI:        "/console/login/LoginForm.jsp",
			status:         http.StatusOK,
			contentType:    "text/html",
			headers:        map[string]string{"Server": "WebLogic Server 12.2.1.4.0"},
			body:           `<html><head><title>Oracle WebLogic Server Administration Console</title></head></html>`,
			wantCVEs:       []string{"CVE-2020-14750", "CVE-2020-14882", "CVE-2020-2883"},
			forbiddenCVEs:  []string{"CVE-2018-3191", "CVE-2018-3245"},
			wantProduct:    "Oracle WebLogic Server",
			wantObserved:   "12.2.1.4.0",
			wantNormalized: "12.2.1.4.0",
			wantSourceKind: "weblogic_server_header",
		},
		{
			name:           "weblogic affected 12.2.1.3.0 matches all 5 advisories",
			productArg:     "weblogic",
			wantURI:        "/console/login/LoginForm.jsp",
			status:         http.StatusOK,
			contentType:    "text/html",
			body:           `<html><head><title>Oracle WebLogic Server</title></head><body>WebLogic Server Version: 12.2.1.3.0</body></html>`,
			wantCVEs:       []string{"CVE-2020-14750", "CVE-2020-14882", "CVE-2020-2883", "CVE-2018-3191", "CVE-2018-3245"},
			wantProduct:    "Oracle WebLogic Server",
			wantObserved:   "12.2.1.3.0",
			wantNormalized: "12.2.1.3.0",
			wantSourceKind: "weblogic_console_login",
		},
		{
			name:        "weblogic truncated 4-part version rejected",
			productArg:  "weblogic",
			wantURI:     "/console/login/LoginForm.jsp",
			status:      http.StatusOK,
			contentType: "text/html",
			body:        `<html><head><title>Oracle WebLogic Server</title></head><body>WebLogic Server Version: 12.2.1.4</body></html>`,
		},

		// =================================================================
		// JetBrains TeamCity (1 advisory)
		// =================================================================
		{
			name:        "teamcity clean patched 2023.11.4",
			productArg:  "teamcity",
			wantURI:     "/login.html",
			status:      http.StatusOK,
			contentType: "text/html",
			body:        `<html><head><title>Log in to TeamCity</title></head><body><footer>JetBrains TeamCity Enterprise 2023.11.4 (build 147586)</footer></body></html>`,
		},
		{
			name:        "teamcity clean 2024.03 zero-padded month",
			productArg:  "teamcity",
			wantURI:     "/login.html",
			status:      http.StatusOK,
			contentType: "text/html",
			body:        `<html><head><title>Log in to TeamCity</title></head><body><footer>JetBrains TeamCity Version 2024.03</footer></body></html>`,
		},
		{
			name:           "teamcity affected 2023.11.3 matches CVE-2024-27198",
			productArg:     "teamcity",
			wantURI:        "/login.html",
			status:         http.StatusOK,
			contentType:    "text/html",
			body:           `<html><head><title>Log in to TeamCity</title></head><body><footer>JetBrains TeamCity Professional Version 2023.11.3 (build 147512)</footer></body></html>`,
			wantCVEs:       []string{"CVE-2024-27198"},
			wantProduct:    "JetBrains TeamCity",
			wantObserved:   "2023.11.3",
			wantNormalized: "2023.11.3",
			wantSourceKind: "teamcity_login_html",
		},
		{
			name:        "teamcity missing JetBrains attribution rejected",
			productArg:  "teamcity",
			wantURI:     "/login.html",
			status:      http.StatusOK,
			contentType: "text/html",
			body:        `<html><head><title>TeamCity</title></head><body>Version 2023.11.3</body></html>`,
		},
		{
			name:        "teamcity EAP prerelease rejected",
			productArg:  "teamcity",
			wantURI:     "/login.html",
			status:      http.StatusOK,
			contentType: "text/html",
			body:        `<html><head><title>Log in to TeamCity</title></head><body>JetBrains TeamCity 2023.11.3 EAP</body></html>`,
		},

		// =================================================================
		// Microsoft Exchange Server (1 advisory, ProxyLogon)
		// =================================================================
		{
			name:        "exchange clean patched 2013 CU21 15.0.1395.12",
			productArg:  "exchange",
			wantURI:     "/owa/auth/logon.aspx",
			status:      http.StatusOK,
			contentType: "text/html",
			headers:     map[string]string{"X-OWA-Version": "15.0.1395.12", "X-FEServer": "EXCH2013"},
			body:        `<html><head><title>Outlook Web App</title></head></html>`,
		},
		{
			name:        "exchange clean patched 2016 CU19 15.1.2176.9",
			productArg:  "exchange",
			wantURI:     "/owa/auth/logon.aspx",
			status:      http.StatusOK,
			contentType: "text/html",
			headers:     map[string]string{"X-OWA-Version": "15.1.2176.9", "X-FEServer": "EXCH2016"},
			body:        `<html><head><title>Outlook</title></head></html>`,
		},
		{
			name:        "exchange clean patched 2019 CU9 15.2.858.5",
			productArg:  "exchange",
			wantURI:     "/owa/auth/logon.aspx",
			status:      http.StatusOK,
			contentType: "text/html",
			headers:     map[string]string{"X-OWA-Version": "15.2.858.5", "X-FEServer": "EXCH2019"},
			body:        `<html><head><title>Outlook</title></head></html>`,
		},
		{
			name:           "exchange affected 2013 CU23 15.0.1497.2 via X-OWA-Version",
			productArg:     "exchange",
			wantURI:        "/owa/auth/logon.aspx",
			status:         http.StatusOK,
			contentType:    "text/html",
			headers:        map[string]string{"X-OWA-Version": "15.0.1497.2", "X-FEServer": "EXCH2013"},
			body:           `<html><head><title>Outlook Web App</title></head></html>`,
			wantCVEs:       []string{"CVE-2021-26855"},
			wantProduct:    "Microsoft Exchange Server",
			wantObserved:   "15.0.1497.2",
			wantNormalized: "15.0.1497.2",
			wantSourceKind: "exchange_x_owa_version",
		},
		{
			name:           "exchange affected 2016 CU19 15.1.2176.2 via OWA static path",
			productArg:     "exchange",
			wantURI:        "/owa/auth/logon.aspx",
			status:         http.StatusOK,
			contentType:    "text/html",
			body:           `<html><head><title>Outlook</title><link rel="shortcut icon" href="/owa/auth/15.1.2176.2/themes/resources/favicon.ico"></head><body>Microsoft Exchange</body></html>`,
			wantCVEs:       []string{"CVE-2021-26855"},
			wantProduct:    "Microsoft Exchange Server",
			wantObserved:   "15.1.2176.2",
			wantNormalized: "15.1.2176.2",
			wantSourceKind: "exchange_owa_asset_path",
		},
		{
			name:           "exchange affected 2019 CU8 15.2.792.3 via X-OWA-Version",
			productArg:     "exchange",
			wantURI:        "/owa/auth/logon.aspx",
			status:         http.StatusOK,
			contentType:    "text/html",
			headers:        map[string]string{"X-OWA-Version": "15.2.792.3"},
			body:           `<html><head><title>Outlook</title></head><body><form action="/owa/auth.owa">Outlook Web App</form></body></html>`,
			wantCVEs:       []string{"CVE-2021-26855"},
			wantProduct:    "Microsoft Exchange Server",
			wantObserved:   "15.2.792.3",
			wantNormalized: "15.2.792.3",
			wantSourceKind: "exchange_x_owa_version",
		},
		{
			name:        "exchange truncated 3-part build rejected",
			productArg:  "exchange",
			wantURI:     "/owa/auth/logon.aspx",
			status:      http.StatusOK,
			contentType: "text/html",
			headers:     map[string]string{"X-OWA-Version": "15.1.2176", "X-FEServer": "EXCH2016"},
			body:        `<html><head><title>Outlook</title></head></html>`,
		},
		{
			name:        "exchange uncorroborated X-OWA-Version on nginx decoy rejected",
			productArg:  "exchange",
			wantURI:     "/owa/auth/logon.aspx",
			status:      http.StatusOK,
			contentType: "text/html",
			headers:     map[string]string{"X-OWA-Version": "15.1.2176.2", "Server": "nginx/1.24.0"},
			body:        `<html><head><title>Welcome to nginx!</title></head></html>`,
		},

		// =================================================================
		// Webmin / Usermin (1 advisory)
		// =================================================================
		{
			name:        "webmin clean patched 2.680",
			productArg:  "webmin",
			wantURI:     "/",
			status:      http.StatusOK,
			contentType: "text/html",
			headers:     map[string]string{"Server": "MiniServ/2.680"},
			body:        `<html><head><title>Login to Webmin</title></head><body>Login to Webmin</body></html>`,
		},
		{
			name:           "webmin affected 2.670 matches CVE-2026-149213",
			productArg:     "webmin",
			wantURI:        "/",
			status:         http.StatusOK,
			contentType:    "text/html",
			headers:        map[string]string{"Server": "MiniServ/2.670"},
			body:           `<html><head><title>Login to Webmin</title></head><body>Login to Webmin</body></html>`,
			wantCVEs:       []string{"CVE-2026-149213"},
			wantProduct:    "Webmin",
			wantObserved:   "2.670",
			wantNormalized: "2.670",
			wantSourceKind: "miniserv_header_webmin_html",
		},
		{
			name:        "usermin clean patched 2.580",
			productArg:  "webmin",
			wantURI:     "/",
			status:      http.StatusOK,
			contentType: "text/html",
			headers:     map[string]string{"Server": "MiniServ/2.580"},
			body:        `<html><head><title>Login to Usermin</title></head><body>Login to Usermin</body></html>`,
		},
		{
			name:           "usermin affected 2.570 matches CVE-2026-149213",
			productArg:     "webmin",
			wantURI:        "/",
			status:         http.StatusOK,
			contentType:    "text/html",
			headers:        map[string]string{"Server": "MiniServ/2.570"},
			body:           `<html><head><title>Login to Usermin</title></head><body>Login to Usermin</body></html>`,
			wantCVEs:       []string{"CVE-2026-149213"},
			wantProduct:    "Usermin",
			wantObserved:   "2.570",
			wantNormalized: "2.570",
			wantSourceKind: "miniserv_header_usermin_html",
		},
		{
			name:           "webmin 2.590 affected while usermin 2.590 is patched",
			productArg:     "webmin",
			wantURI:        "/",
			status:         http.StatusOK,
			contentType:    "text/html",
			headers:        map[string]string{"Server": "MiniServ/2.590"},
			body:           `<html><head><title>Login to Webmin</title></head><body>Webmin</body></html>`,
			wantCVEs:       []string{"CVE-2026-149213"},
			wantProduct:    "Webmin",
			wantObserved:   "2.590",
			wantNormalized: "2.590",
			wantSourceKind: "miniserv_header_webmin_html",
		},
		{
			name:        "usermin 2.590 cleanly outside < 2.580",
			productArg:  "webmin",
			wantURI:     "/",
			status:      http.StatusOK,
			contentType: "text/html",
			headers:     map[string]string{"Server": "MiniServ/2.590"},
			body:        `<html><head><title>Login to Usermin</title></head><body>Usermin</body></html>`,
		},
		{
			name:        "ambiguous MiniServ without Webmin or Usermin HTML rejected",
			productArg:  "webmin",
			wantURI:     "/",
			status:      http.StatusOK,
			contentType: "text/html",
			headers:     map[string]string{"Server": "MiniServ/2.570"},
			body:        `<html><head><title>Login</title></head><body>Enter credentials</body></html>`,
		},
		{
			name:        "ambiguous MiniServ mentioning both Webmin and Usermin rejected",
			productArg:  "webmin",
			wantURI:     "/",
			status:      http.StatusOK,
			contentType: "text/html",
			headers:     map[string]string{"Server": "MiniServ/2.570"},
			body:        `<html><head><title>Webmin and Usermin Portal</title></head></html>`,
		},
		{
			name:        "webmin downstream Debian server header rejected",
			productArg:  "webmin",
			wantURI:     "/",
			status:      http.StatusOK,
			contentType: "text/html",
			headers:     map[string]string{"Server": "MiniServ/2.570 (Debian)"},
			body:        `<html><head><title>Login to Webmin</title></head></html>`,
		},

		// =================================================================
		// Shared negative / protocol / admission controls
		// =================================================================
		{
			name:           "custom path override honored for teamcity",
			productArg:     "teamcity",
			pathArg:        "/ci/login.html",
			wantURI:        "/ci/login.html",
			status:         http.StatusOK,
			contentType:    "text/html",
			body:           `<html><head><title>Log in to TeamCity</title></head><body>JetBrains TeamCity 2023.11.3</body></html>`,
			wantCVEs:       []string{"CVE-2024-27198"},
			wantProduct:    "JetBrains TeamCity",
			wantObserved:   "2023.11.3",
			wantNormalized: "2023.11.3",
			wantSourceKind: "teamcity_login_html",
		},
		{
			name:        "HTTP 401 rejected",
			productArg:  "teamcity",
			wantURI:     "/login.html",
			status:      http.StatusUnauthorized,
			contentType: "text/html",
			body:        `<html><head><title>TeamCity</title></head><body>JetBrains TeamCity 2023.11.3</body></html>`,
		},
		{
			name:        "HTTP 403 rejected",
			productArg:  "weblogic",
			wantURI:     "/console/login/LoginForm.jsp",
			status:      http.StatusForbidden,
			contentType: "text/html",
			body:        `<html><body>WebLogic Server Version: 12.2.1.4.0</body></html>`,
		},
		{
			name:        "HTTP 302 redirect rejected",
			productArg:  "exchange",
			wantURI:     "/owa/auth/logon.aspx",
			status:      http.StatusFound,
			contentType: "text/html",
			headers:     map[string]string{"X-OWA-Version": "15.1.2176.2", "X-FEServer": "EXCH2016", "Location": "/owa/"},
		},
		{
			name:        "truncated oversized body rejected",
			productArg:  "teamcity",
			wantURI:     "/login.html",
			status:      http.StatusOK,
			contentType: "text/html",
			body:        `<html><head><title>TeamCity</title></head><body>JetBrains TeamCity 2023.11.3` + strings.Repeat("<!-- pad -->\n", 66000) + `</body></html>`,
		},
		{
			name:       "wrong endpoint port skipped before dial",
			productArg: "nagios_xi",
			wrongPort:  true,
		},
		{
			name:        "invalid path rejected before dial",
			productArg:  "teamcity",
			pathArg:     "//evil.example/login.html?x=1",
			invalidPath: true,
		},
		{
			name:           "invalid product enum rejected before dial",
			productArg:     "unknown_app",
			invalidProduct: true,
		},
		{
			name:       "forged profile args rejected before dial",
			productArg: "teamcity",
			forged:     true,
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
				w.Header().Set("Server", "MiniServ/2.570")
				w.Header().Set("Content-Type", "text/html")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`<html><head><title>Login to Webmin</title></head></html>`))
			}))
			defer decoy.Close()
			du, _ := url.Parse(decoy.URL)
			decoyPort, _ := strconv.Atoi(du.Port())

			kv := &fakeKVStore{data: map[string]string{"scan:entweb-rel": encodeTestScan(t, activeTestScan("entweb-rel", 1))}}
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

			logger := &enterpriseWebFixtureLogger{}
			manager := &ScanManager{
				ctx: ctx, currentScanID: "entweb-rel", apiBaseURL: api.URL, apiHTTPClient: api.Client(),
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
				extra += `,"version":"2023.11.3","review":true`
			}

			var profile Template
			raw := fmt.Appendf(nil, `{
				"id":"entweb-rel","name":"Enterprise web release review","type":"custom",
				"enabled_scripts":["scribe:enterprise-web-release"],
				"scan_options":{"scan_types":["vulnerability"]},
				"scribe_policy_args":{"enterprise-web-release":{
					"endpoint_ip":"127.0.0.1","endpoint_port":%d,"product":%q%s}}
			}`, selectedPort, tc.productArg, extra)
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
			if tc.invalidPath || tc.invalidProduct {
				if err == nil {
					t.Fatalf("expected invalid policy arg to be rejected at admission")
				}
				if hits.Load() != 0 || decoyHits.Load() != 0 {
					t.Fatalf("unexpected dial on invalid policy arg")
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
					v.Metadata["module_id"] != "enterprise-web-release" || v.Metadata["verdict"] != "unknown" ||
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
					"evidence_class":         "affected_release",
					"review":                 true,
					"related_cve":            cve,
					"advisory_id":            cve,
					"product":                tc.wantProduct,
					"product_key":            tc.productArg,
					"observed_release":       tc.wantObserved,
					"normalized_release":     tc.wantNormalized,
					"source_kind":            tc.wantSourceKind,
					"match_outcome":          "unknown",
					"match_reason":           "prerequisites_unverified",
					"prerequisites_verified": false,
					"exploitation_verified":  false,
					"backport_risk":          false,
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
				Ports: []scribe.PortFact{
					{Port: port, Protocol: "tcp", State: "open", Service: "http", Product: "Nagios XI", Version: "5.8.4"},
					{Port: port + 1, Protocol: "tcp", State: "open", Service: "http"},
				},
			},
			scribe.Selection{
				IDs: []string{"enterprise-web-release"},
				PolicyArgs: scribe.ProfilePolicyArgs{
					"enterprise-web-release": {
						"endpoint_ip":   json.RawMessage(`"127.0.0.1"`),
						"endpoint_port": json.RawMessage(fmt.Sprintf("%d", port)),
						"product":       json.RawMessage(`"nagios_xi"`),
					},
				},
			},
		)
		if err != nil {
			t.Fatal(err)
		}
		if summary.Failed != 0 || len(summary.Failures) != 0 || summary.Completed != 1 || summary.Skipped != 1 || len(records) != 0 {
			t.Fatalf("unexpected RunForHost result on forged target facts: summary=%+v records=%+v", summary, records)
		}
		if hits.Load() != 1 {
			t.Fatalf("expected 1 HTTP GET, got %d", hits.Load())
		}
	})

	t.Run("direct RunForHost rejects invalid path pre-dial", func(t *testing.T) {
		var hits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<html><head><title>Log in to TeamCity</title></head><body>JetBrains TeamCity 2023.11.3</body></html>`))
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
				IDs: []string{"enterprise-web-release"},
				PolicyArgs: scribe.ProfilePolicyArgs{
					"enterprise-web-release": {
						"endpoint_ip":   json.RawMessage(`"127.0.0.1"`),
						"endpoint_port": json.RawMessage(fmt.Sprintf("%d", port)),
						"product":       json.RawMessage(`"teamcity"`),
						"path":          json.RawMessage(`"//evil.example/login.html?x=1"`),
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

func TestEnterpriseWebReleaseFailClosed(t *testing.T) {
	ctx := context.Background()
	t.Setenv("SIRIUS_API_KEY", "fixture-key")
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	catalog := scribe.NewCatalog(os.Getenv("ENTERPRISE_WEB_RELEASE_REPO"), nil)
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
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`<html><head><title>Log in to TeamCity</title></head><body>JetBrains TeamCity 2023.11.3</body></html>`))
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
			IDs: []string{"enterprise-web-release"},
			PolicyArgs: scribe.ProfilePolicyArgs{
				"enterprise-web-release": {
					"endpoint_ip":   json.RawMessage(`"127.0.0.1"`),
					"endpoint_port": json.RawMessage(fmt.Sprintf("%d", port)),
					"product":       json.RawMessage(`"teamcity"`),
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

	kv := &fakeKVStore{data: map[string]string{"scan:entweb-fc": encodeTestScan(t, activeTestScan("entweb-fc", 1))}}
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

	logger := &enterpriseWebFixtureLogger{}
	sm := &ScanManager{
		ctx: ctx, currentScanID: "entweb-fc", apiBaseURL: api.URL, apiHTTPClient: api.Client(),
		scanUpdater: &ScanUpdater{kvStore: kv, keyed: true}, kvStore: kv, logger: logger,
		scribe: &scribeRuntime{catalog: catalog, runner: runner},
	}

	var profile Template
	raw := fmt.Appendf(nil, `{
		"id":"entweb-fc","name":"Enterprise web fail-closed","type":"custom",
		"enabled_scripts":["scribe:enterprise-web-release"],
		"scan_options":{"scan_types":["vulnerability"]},
		"scribe_policy_args":{"enterprise-web-release":{
			"endpoint_ip":"127.0.0.1","endpoint_port":%d,"product":"teamcity"}}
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
}
