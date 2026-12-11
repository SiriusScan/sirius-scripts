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
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/SiriusScan/app-scanner/internal/scribe"
	"github.com/SiriusScan/go-api/sirius"
)

func TestCMSReleaseSavedProfile(t *testing.T) {
	ctx := context.Background()
	t.Setenv("SIRIUS_API_KEY", "fixture-key")
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	catalog := scribe.NewCatalog(os.Getenv("CMS_RELEASE_REPO"), nil)
	if err := catalog.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()

	wp471HTML := `<!DOCTYPE html><html><head><meta name="generator" content="WordPress 4.7.1" /></head><body>Welcome</body></html>`
	wp631HTML := `<!DOCTYPE html><html><head><meta content='WordPress 6.3.1' name='Generator'></head><body>Welcome</body></html>`
	wp632HTML := `<!DOCTYPE html><html><head><meta name="generator" content="WordPress 6.3.2" /></head><body>Welcome</body></html>`
	wp47RSS := `<?xml version="1.0" encoding="UTF-8"?><rss version="2.0"><channel><title>Site</title><generator>https://wordpress.org/?v=4.7</generator></channel></rss>`
	wpBareHTML := `<!DOCTYPE html><html><head><meta name="generator" content="WordPress" /></head><body>Welcome</body></html>`
	wpCommentHTML := `<!DOCTYPE html><html><head><!-- <meta name="generator" content="WordPress 4.7.1" /> --></head><body>Welcome</body></html>`
	wpBackportHTML := `<!DOCTYPE html><html><head><meta name="generator" content="WordPress 4.7.1+deb9u1" /></head><body>Welcome</body></html>`
	wpPrereleaseHTML := `<!DOCTYPE html><html><head><meta name="generator" content="WordPress 6.3.0-rc1" /></head><body>Welcome</body></html>`

	drupal11412Changelog := "Drupal 11.4.12, 2026-09-01\n-----------------------\n- Security fix.\n\nDrupal 11.4.11, 2026-08-01\n"
	drupal11413Changelog := "Drupal 11.4.13, 2026-09-15\n-----------------------\n- Security fix.\n"
	drupal11414Changelog := "Drupal 11.4.14, 2026-10-01\n-----------------------\n- Patched.\n"
	drupal757Changelog := "Drupal 7.57, 2018-02-21\n-----------------------\n- Legacy release.\n\nDrupal 7.56, 2017-06-21\n"
	drupalMajorOnlyHTML := `<!DOCTYPE html><html><head><meta name="generator" content="Drupal 10 (https://www.drupal.org)" /></head><body>Drupal site</body></html>`
	drupalExplicitRootHTML := `<!DOCTYPE html><html><head><meta name="generator" content="Drupal 10 (https://www.drupal.org)" /></head><body><footer>Drupal 10.6.21</footer></body></html>`
	drupalBackportChangelog := "Drupal 8.5.0-1ubuntu1, 2018-03-07\n-----------------------\n"
	drupalPrereleaseChangelog := "Drupal 11.4.0-beta1, 2026-01-01\n-----------------------\n"

	joomla427XML := `<?xml version="1.0" encoding="UTF-8"?><extension type="file" method="upgrade"><name>files_joomla</name><author>Joomla! Project</author><version>4.2.7</version></extension>`
	joomla428XML := `<?xml version="1.0" encoding="UTF-8"?><extension type="file" method="upgrade"><name>files_joomla</name><version>4.2.8</version></extension>`
	joomla547XML := `<?xml version="1.0" encoding="UTF-8"?><extension type="file"><name>files_joomla</name><version>5.4.7</version></extension>`
	joomla548XML := `<?xml version="1.0" encoding="UTF-8"?><extension type="file"><name>files_joomla</name><version>5.4.8</version></extension>`
	joomlaThirdPartyXML := `<?xml version="1.0" encoding="UTF-8"?><extension type="component"><name>com_example</name><version>4.2.7</version></extension>`
	joomlaBackportXML := `<?xml version="1.0" encoding="UTF-8"?><extension type="file"><name>files_joomla</name><version>4.2.7-el8</version></extension>`
	joomlaPrereleaseXML := `<?xml version="1.0" encoding="UTF-8"?><extension type="file"><name>files_joomla</name><version>4.2.7-alpha1</version></extension>`

	pma490HTML := `<!DOCTYPE html><html><head><title>phpMyAdmin 4.9.0</title></head><body>Login</body></html>`
	pma4901HTML := `<!DOCTYPE html><html><head><title>phpMyAdmin 4.9.0.1 - localhost</title></head><body>Login</body></html>`
	pma462HTML := `<!DOCTYPE html><html><head><title>phpMyAdmin</title></head><body><p>Version information: 4.6.2</p></body></html>`
	pma503HTML := `<!DOCTYPE html><html><head><title>phpMyAdmin 5.0.3</title></head><body>Login</body></html>`
	pmaBareHTML := `<!DOCTYPE html><html><head><title>phpMyAdmin</title></head><body>Login</body></html>`
	pmaTwoPartHTML := `<!DOCTYPE html><html><head><title>phpMyAdmin 4.9</title></head><body>Login</body></html>`
	pmaBackportHTML := `<!DOCTYPE html><html><head><title>phpMyAdmin 4.9.0+deb10u2</title></head><body>Login</body></html>`
	pmaPrereleaseHTML := `<!DOCTYPE html><html><head><title>phpMyAdmin 5.0.0-dev</title></head><body>Login</body></html>`

	wp471Expected := []string{
		"CVE-2012-6707", "CVE-2017-1001000", "CVE-2017-14719", "CVE-2017-14722",
		"CVE-2017-14723", "CVE-2017-16510", "CVE-2017-5610", "CVE-2017-5611",
		"CVE-2017-8295", "CVE-2017-9062", "CVE-2017-9065", "CVE-2017-9066",
		"CVE-2018-20151", "CVE-2018-6389", "CVE-2019-17671", "CVE-2020-28032",
		"CVE-2020-28033", "CVE-2020-28035", "CVE-2020-28036", "CVE-2020-28037",
		"CVE-2023-5561",
	}
	wp47Expected := append([]string{"CVE-2017-5487", "CVE-2017-5491", "CVE-2017-5493"}, wp471Expected...)
	sort.Strings(wp47Expected)

	for _, tc := range []struct {
		name           string
		product        string
		pathArg        string
		wantURI        string
		status         int
		contentType    string
		headers        map[string]string
		body           string
		wrongPort      bool
		forged         bool
		wantCVEs       []string
		wantObserved   string
		wantPrereqUnv  map[string]bool
	}{
		{
			name:         "wordpress 4.7.1 multi-cve with mixed prerequisites",
			product:      "wordpress",
			wantURI:      "/",
			status:       http.StatusOK,
			contentType:  "text/html; charset=utf-8",
			body:         wp471HTML,
			wantCVEs:     wp471Expected,
			wantObserved: "4.7.1",
			wantPrereqUnv: map[string]bool{
				"CVE-2017-1001000": true,
				"CVE-2017-8295":    true,
				"CVE-2017-9062":    true,
				"CVE-2017-9065":    true,
				"CVE-2020-28033":   true,
				"CVE-2020-28036":   true,
			},
		},
		{
			name:         "wordpress 4.7 RSS feed normalizes to 4.7.0",
			product:      "wordpress",
			pathArg:      "/feed/",
			wantURI:      "/feed/",
			status:       http.StatusOK,
			contentType:  "application/rss+xml; charset=utf-8",
			body:         wp47RSS,
			wantCVEs:     wp47Expected,
			wantObserved: "4.7.0",
			wantPrereqUnv: map[string]bool{
				"CVE-2017-1001000": true,
				"CVE-2017-8295":    true,
				"CVE-2017-9062":    true,
				"CVE-2017-9065":    true,
				"CVE-2020-28033":   true,
				"CVE-2020-28036":   true,
			},
		},
		{
			name:         "wordpress 6.3.1 affected boundary",
			product:      "wordpress",
			wantURI:      "/",
			status:       http.StatusOK,
			contentType:  "text/html",
			body:         wp631HTML,
			wantCVEs:     []string{"CVE-2023-5561"},
			wantObserved: "6.3.1",
		},
		{
			name:        "wordpress 6.3.2 patched clean",
			product:     "wordpress",
			wantURI:     "/",
			status:      http.StatusOK,
			contentType: "text/html",
			body:        wp632HTML,
		},
		{
			name:        "wordpress bare generator rejected",
			product:     "wordpress",
			wantURI:     "/",
			status:      http.StatusOK,
			contentType: "text/html",
			body:        wpBareHTML,
		},
		{
			name:        "wordpress html comment generator ignored",
			product:     "wordpress",
			wantURI:     "/",
			status:      http.StatusOK,
			contentType: "text/html",
			body:        wpCommentHTML,
		},
		{
			name:         "drupal 11.4.12 multi-cve changelog",
			product:      "drupal",
			wantURI:      "/CHANGELOG.txt",
			status:       http.StatusOK,
			contentType:  "text/plain; charset=utf-8",
			headers:      map[string]string{"X-Generator": "Drupal 11 (https://www.drupal.org)"},
			body:         drupal11412Changelog,
			wantCVEs:     []string{"CVE-2026-132165", "CVE-2026-136716"},
			wantObserved: "11.4.12",
		},
		{
			name:         "drupal 11.4.13 boundary changelog",
			product:      "drupal",
			wantURI:      "/CHANGELOG.txt",
			status:       http.StatusOK,
			contentType:  "text/plain",
			body:         drupal11413Changelog,
			wantCVEs:     []string{"CVE-2026-136716"},
			wantObserved: "11.4.13",
		},
		{
			name:        "drupal 11.4.14 patched clean",
			product:     "drupal",
			wantURI:     "/CHANGELOG.txt",
			status:      http.StatusOK,
			contentType: "text/plain",
			body:        drupal11414Changelog,
		},
		{
			name:         "drupal 7.57 legacy changelog multi-cve",
			product:      "drupal",
			wantURI:      "/CHANGELOG.txt",
			status:       http.StatusOK,
			contentType:  "text/plain",
			body:         drupal757Changelog,
			wantCVEs:     []string{"CVE-2018-7600", "CVE-2018-7602", "CVE-2019-6339", "CVE-2022-25271", "CVE-2022-25275", "CVE-2024-55638", "CVE-2026-132165", "CVE-2026-136716", "CVE-2026-55806"},
			wantObserved: "7.57",
			wantPrereqUnv: map[string]bool{
				"CVE-2019-6339":  true,
				"CVE-2022-25275": true,
			},
		},
		{
			name:        "drupal major-only X-Generator 10 rejected",
			product:     "drupal",
			pathArg:     "/",
			wantURI:     "/",
			status:      http.StatusOK,
			contentType: "text/html",
			headers:     map[string]string{"X-Generator": "Drupal 10 (https://www.drupal.org)"},
			body:        drupalMajorOnlyHTML,
		},
		{
			name:         "drupal root explicit X.Y.Z accepted when major agrees",
			product:      "drupal",
			pathArg:      "/",
			wantURI:      "/",
			status:       http.StatusOK,
			contentType:  "text/html",
			headers:      map[string]string{"X-Generator": "Drupal 10 (https://www.drupal.org)"},
			body:         drupalExplicitRootHTML,
			wantCVEs:     []string{"CVE-2026-132165", "CVE-2026-136716"},
			wantObserved: "10.6.21",
		},
		{
			name:         "joomla 4.2.7 multi-cve manifest xml",
			product:      "joomla",
			wantURI:      "/administrator/manifests/files/joomla.xml",
			status:       http.StatusOK,
			contentType:  "application/xml; charset=utf-8",
			body:         joomla427XML,
			wantCVEs:     []string{"CVE-2023-23752", "CVE-2023-23755", "CVE-2026-90907", "CVE-2026-90917", "CVE-2026-90918", "CVE-2026-92227"},
			wantObserved: "4.2.7",
			wantPrereqUnv: map[string]bool{
				"CVE-2023-23755": true,
				"CVE-2026-92227": true,
			},
		},
		{
			name:         "joomla 4.2.8 boundary xml",
			product:      "joomla",
			wantURI:      "/administrator/manifests/files/joomla.xml",
			status:       http.StatusOK,
			contentType:  "text/xml",
			body:         joomla428XML,
			wantCVEs:     []string{"CVE-2023-23755", "CVE-2026-90907", "CVE-2026-90917", "CVE-2026-90918", "CVE-2026-92227"},
			wantObserved: "4.2.8",
			wantPrereqUnv: map[string]bool{
				"CVE-2023-23755": true,
				"CVE-2026-92227": true,
			},
		},
		{
			name:         "joomla 5.4.7 affected boundary",
			product:      "joomla",
			wantURI:      "/administrator/manifests/files/joomla.xml",
			status:       http.StatusOK,
			contentType:  "application/xml",
			body:         joomla547XML,
			wantCVEs:     []string{"CVE-2026-90907", "CVE-2026-90917", "CVE-2026-90918", "CVE-2026-92227"},
			wantObserved: "5.4.7",
			wantPrereqUnv: map[string]bool{
				"CVE-2026-92227": true,
			},
		},
		{
			name:        "joomla 5.4.8 patched clean",
			product:     "joomla",
			wantURI:     "/administrator/manifests/files/joomla.xml",
			status:      http.StatusOK,
			contentType: "application/xml",
			body:        joomla548XML,
		},
		{
			name:        "joomla non-core extension xml rejected",
			product:     "joomla",
			wantURI:     "/administrator/manifests/files/joomla.xml",
			status:      http.StatusOK,
			contentType: "application/xml",
			body:        joomlaThirdPartyXML,
		},
		{
			name:         "phpmyadmin 4.9.0 multi-cve",
			product:      "phpmyadmin",
			wantURI:      "/",
			status:       http.StatusOK,
			contentType:  "text/html",
			body:         pma490HTML,
			wantCVEs:     []string{"CVE-2019-11768", "CVE-2019-18622", "CVE-2020-26935"},
			wantObserved: "4.9.0",
		},
		{
			name:         "phpmyadmin 4.9.0.1 4-part boundary",
			product:      "phpmyadmin",
			wantURI:      "/",
			status:       http.StatusOK,
			contentType:  "text/html",
			body:         pma4901HTML,
			wantCVEs:     []string{"CVE-2019-18622", "CVE-2020-26935"},
			wantObserved: "4.9.0.1",
		},
		{
			name:         "phpmyadmin 4.6.2 workbook coalesced multi-cve",
			product:      "phpmyadmin",
			wantURI:      "/",
			status:       http.StatusOK,
			contentType:  "text/html",
			body:         pma462HTML,
			wantCVEs:     []string{"CVE-2016-5702", "CVE-2016-5703", "CVE-2016-5706", "CVE-2016-5730", "CVE-2016-5734", "CVE-2016-5739", "CVE-2016-6606", "CVE-2016-6611", "CVE-2019-11768", "CVE-2019-18622", "CVE-2019-6798"},
			wantObserved: "4.6.2",
			wantPrereqUnv: map[string]bool{
				"CVE-2016-5702": true,
				"CVE-2016-5730": true,
			},
		},
		{
			name:        "phpmyadmin 5.0.3 patched clean",
			product:     "phpmyadmin",
			wantURI:     "/",
			status:      http.StatusOK,
			contentType: "text/html",
			body:        pma503HTML,
		},
		{
			name:        "phpmyadmin bare title rejected",
			product:     "phpmyadmin",
			wantURI:     "/",
			status:      http.StatusOK,
			contentType: "text/html",
			body:        pmaBareHTML,
		},
		{
			name:        "phpmyadmin 2-part branch-only rejected",
			product:     "phpmyadmin",
			wantURI:     "/",
			status:      http.StatusOK,
			contentType: "text/html",
			body:        pmaTwoPartHTML,
		},
		{
			name:        "cross-product mismatch wordpress served to joomla",
			product:     "joomla",
			pathArg:     "/",
			wantURI:     "/",
			status:      http.StatusOK,
			contentType: "text/html",
			body:        wp471HTML,
		},
		{
			name:        "cross-product mismatch joomla xml served to wordpress",
			product:     "wordpress",
			wantURI:     "/",
			status:      http.StatusOK,
			contentType: "application/xml",
			body:        joomla427XML,
		},
		{
			name:        "cross-product mismatch phpmyadmin served to drupal",
			product:     "drupal",
			pathArg:     "/",
			wantURI:     "/",
			status:      http.StatusOK,
			contentType: "text/html",
			body:        pma490HTML,
		},
		{
			name:        "cross-product mismatch drupal served to phpmyadmin",
			product:     "phpmyadmin",
			wantURI:     "/",
			status:      http.StatusOK,
			contentType: "text/plain",
			headers:     map[string]string{"X-Generator": "Drupal 10"},
			body:        drupal11412Changelog,
		},
		{
			name:        "backport rejected wordpress deb",
			product:     "wordpress",
			wantURI:     "/",
			status:      http.StatusOK,
			contentType: "text/html",
			body:        wpBackportHTML,
		},
		{
			name:        "backport rejected drupal ubuntu",
			product:     "drupal",
			wantURI:     "/CHANGELOG.txt",
			status:      http.StatusOK,
			contentType: "text/plain",
			body:        drupalBackportChangelog,
		},
		{
			name:        "backport rejected joomla el8",
			product:     "joomla",
			wantURI:     "/administrator/manifests/files/joomla.xml",
			status:      http.StatusOK,
			contentType: "application/xml",
			body:        joomlaBackportXML,
		},
		{
			name:        "backport rejected phpmyadmin deb",
			product:     "phpmyadmin",
			wantURI:     "/",
			status:      http.StatusOK,
			contentType: "text/html",
			body:        pmaBackportHTML,
		},
		{
			name:        "prerelease rejected wordpress rc1",
			product:     "wordpress",
			wantURI:     "/",
			status:      http.StatusOK,
			contentType: "text/html",
			body:        wpPrereleaseHTML,
		},
		{
			name:        "prerelease rejected drupal beta1",
			product:     "drupal",
			wantURI:     "/CHANGELOG.txt",
			status:      http.StatusOK,
			contentType: "text/plain",
			body:        drupalPrereleaseChangelog,
		},
		{
			name:        "prerelease rejected joomla alpha1",
			product:     "joomla",
			wantURI:     "/administrator/manifests/files/joomla.xml",
			status:      http.StatusOK,
			contentType: "application/xml",
			body:        joomlaPrereleaseXML,
		},
		{
			name:        "prerelease rejected phpmyadmin dev",
			product:     "phpmyadmin",
			wantURI:     "/",
			status:      http.StatusOK,
			contentType: "text/html",
			body:        pmaPrereleaseHTML,
		},
		{
			name:        "truncated oversized body inconclusive",
			product:     "wordpress",
			wantURI:     "/",
			status:      http.StatusOK,
			contentType: "text/html",
			body:        wp471HTML + strings.Repeat("<!-- pad -->\n", 66000),
		},
		{
			name:      "wrong endpoint skipped before dial",
			product:   "wordpress",
			wrongPort: true,
		},
		{
			name:    "forged profile arg rejected before dial",
			product: "wordpress",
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
			u, err := url.Parse(srv.URL)
			if err != nil {
				t.Fatal(err)
			}
			port, err := strconv.Atoi(u.Port())
			if err != nil {
				t.Fatal(err)
			}

			var decoyHits atomic.Int32
			decoy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				decoyHits.Add(1)
				w.WriteHeader(http.StatusOK)
			}))
			defer decoy.Close()
			du, _ := url.Parse(decoy.URL)
			decoyPort, _ := strconv.Atoi(du.Port())

			kv := &fakeKVStore{data: map[string]string{"scan:cms-rel": encodeTestScan(t, activeTestScan("cms-rel", 1))}}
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
				ctx: ctx, currentScanID: "cms-rel", apiBaseURL: api.URL, apiHTTPClient: api.Client(),
				scanUpdater: &ScanUpdater{kvStore: kv, keyed: true}, kvStore: kv, logger: &memoryScanLogger{},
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
				extra += `,"observed_release":"4.7.1","review":true`
			}

			var profile Template
			raw := fmt.Appendf(nil, `{
				"id":"cms-rel","name":"CMS release review","type":"custom",
				"enabled_scripts":["scribe:cms-release"],
				"scan_options":{"scan_types":["vulnerability"]},
				"scribe_policy_args":{"cms-release":{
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

			// Pass intentionally misleading product/version/CPE hints to verify the module never trusts caller hints.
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
				t.Fatalf("decoy listener hit %d times", decoyHits.Load())
			}
			if tc.wrongPort {
				if hits.Load() != 0 {
					t.Fatalf("expected 0 hits on wrong endpoint, got %d", hits.Load())
				}
			} else if hits.Load() != 1 {
				t.Fatalf("expected 1 HTTP GET, got %d", hits.Load())
			}

			if len(tc.wantCVEs) == 0 {
				if len(submitted) != 0 {
					t.Fatalf("expected 0 submissions, got %+v", <-submitted)
				}
				return
			}
			if len(submitted) != 1 {
				t.Fatalf("got %d submissions, want 1", len(submitted))
			}
			req := <-submitted
			if req.Source.Name != "scribe" || req.Host.IP != host.IP || len(req.Host.Ports) != 0 {
				t.Fatalf("unexpected submission envelope: %+v", req)
			}

			gotVIDs := make([]string, 0, len(req.Host.Vulnerabilities))
			for i, rec := range req.Host.Vulnerabilities {
				if !strings.HasPrefix(rec.VID, "SIRIUS-REVIEW-CVE-") {
					t.Fatalf("finding[%d] VID = %q, want SIRIUS-REVIEW-CVE-*", i, rec.VID)
				}
				if strings.HasPrefix(rec.VID, "CVE-") {
					t.Fatalf("finding[%d] emitted canonical CVE VID %q", i, rec.VID)
				}
				if rec.CVEID != "" {
					t.Fatalf("finding[%d] CVEID = %q, want empty", i, rec.CVEID)
				}
				if rec.RiskScore != 0 || rec.CVSSScore != 0 {
					t.Fatalf("finding[%d] scores = (%v, %v), want (0, 0)", i, rec.RiskScore, rec.CVSSScore)
				}
				if rec.Severity != "informational" {
					t.Fatalf("finding[%d] Severity = %q, want informational", i, rec.Severity)
				}
				if rec.Confidence != 0.3 {
					t.Fatalf("finding[%d] Confidence = %v, want 0.3", i, rec.Confidence)
				}
				if !reflect.DeepEqual(rec.Tags, []string{"scribe", "patch-review"}) {
					t.Fatalf("finding[%d] Tags = %#v, want [scribe patch-review]", i, rec.Tags)
				}
				if rec.Metadata["verdict"] != "unknown" {
					t.Fatalf("finding[%d] metadata.verdict = %#v, want unknown", i, rec.Metadata["verdict"])
				}
				if rec.Metadata["review"] != true || rec.Metadata["evidence_class"] != "affected_release" {
					t.Fatalf("finding[%d] review metadata mismatch: %#v", i, rec.Metadata)
				}
				if rec.Metadata["port"] != float64(port) || rec.Metadata["protocol"] != "tcp" {
					t.Fatalf("finding[%d] endpoint metadata mismatch: %#v", i, rec.Metadata)
				}
				dataBytes, err := json.Marshal(rec.Metadata["data"])
				if err != nil {
					t.Fatal(err)
				}
				if len(dataBytes) >= 4096 {
					t.Fatalf("finding[%d] metadata.data size %d >= 4096", i, len(dataBytes))
				}

				fm, ok := rec.Metadata["finding_metadata"].(map[string]any)
				if !ok {
					t.Fatalf("finding[%d] missing finding_metadata: %#v", i, rec.Metadata)
				}
				cve := strings.TrimPrefix(rec.VID, "SIRIUS-REVIEW-")
				if fm["product"] != tc.product || fm["observed_release"] != tc.wantObserved ||
					fm["review"] != true || fm["evidence_class"] != "affected_release" ||
					fm["related_cve"] != cve || fm["advisory_id"] != cve ||
					fm["exploitation_verified"] != false || fm["backport_risk"] != false ||
					fm["prerequisites_verified"] != false {
					t.Fatalf("finding[%d] finding_metadata mismatch: %#v", i, fm)
				}
				if tc.wantPrereqUnv[cve] {
					if fm["match_outcome"] != "unknown" || fm["match_reason"] != "prerequisites_unverified" {
						t.Fatalf("finding[%d] (%s) expected prerequisites_unverified, got %#v", i, cve, fm)
					}
				} else {
					if fm["match_outcome"] != "matched" || fm["match_reason"] != "release_in_range" {
						t.Fatalf("finding[%d] (%s) expected matched/release_in_range, got %#v", i, cve, fm)
					}
				}
				gotVIDs = append(gotVIDs, cve)
			}
			sort.Strings(gotVIDs)
			wantSorted := append([]string(nil), tc.wantCVEs...)
			sort.Strings(wantSorted)
			if !reflect.DeepEqual(gotVIDs, wantSorted) {
				t.Fatalf("matched CVEs mismatch:\n got: %v\nwant: %v", gotVIDs, wantSorted)
			}
		})
	}

	t.Run("target hints never forge findings when server gives no version", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(wpBareHTML))
		}))
		defer srv.Close()
		u, _ := url.Parse(srv.URL)
		port, _ := strconv.Atoi(u.Port())

		facts := scribe.HostFacts{
			IP: "127.0.0.1",
			Ports: []scribe.PortFact{{
				Port: port, Protocol: "tcp", State: "open", Service: "http",
				Product: "WordPress", Version: "4.7.1",
				CPE: []string{"cpe:2.3:a:wordpress:wordpress:4.7.1:*:*:*:*:*:*:*"},
			}},
		}
		sel := scribe.Selection{
			IDs: []string{"cms-release"},
			PolicyArgs: scribe.ProfilePolicyArgs{
				"cms-release": {
					"endpoint_ip":   json.RawMessage(`"127.0.0.1"`),
					"endpoint_port": json.RawMessage(strconv.Itoa(port)),
					"product":       json.RawMessage(`"wordpress"`),
				},
			},
		}
		records, summary, err := runner.RunForHost(ctx, facts, sel)
		if err != nil {
			t.Fatal(err)
		}
		if summary.Completed != 1 || summary.Failed != 0 || len(summary.Failures) != 0 || len(records) != 0 {
			t.Fatalf("unexpected RunForHost result on bare WP with forged hints: records=%d summary=%+v", len(records), summary)
		}
	})
}

func TestCMSReleaseFailClosed(t *testing.T) {
	ctx := context.Background()
	t.Setenv("SIRIUS_API_KEY", "fixture-key")
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	catalog := scribe.NewCatalog(os.Getenv("CMS_RELEASE_REPO"), nil)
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
		_, _ = w.Write([]byte(`<html><head><meta name="generator" content="WordPress 4.7.1" /></head></html>`))
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())

	facts := scribe.HostFacts{
		IP:    "127.0.0.1",
		Ports: []scribe.PortFact{{Port: port, Protocol: "tcp", State: "open", Service: "http"}},
	}
	sel := scribe.Selection{
		IDs: []string{"cms-release"},
		PolicyArgs: scribe.ProfilePolicyArgs{
			"cms-release": {
				"endpoint_ip":   json.RawMessage(`"127.0.0.1"`),
				"endpoint_port": json.RawMessage(strconv.Itoa(port)),
				"product":       json.RawMessage(`"wordpress"`),
			},
		},
	}
	records, summary, err := runner.RunForHost(ctx, facts, sel)
	if err != nil {
		t.Fatal(err)
	}
	if summary.Failed != 0 || len(summary.Failures) != 0 || summary.Completed != 1 || len(records) != 0 {
		t.Fatalf("fail-closed RunForHost failed: records=%d summary=%+v", len(records), summary)
	}

	kv := &fakeKVStore{data: map[string]string{"scan:cms-fc": encodeTestScan(t, activeTestScan("cms-fc", 1))}}
	submitted := make(chan SourcedHostRequest, 4)
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request SourcedHostRequest
		if err := json.NewDecoder(r.Body).Decode(&request); err == nil {
			submitted <- request
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer api.Close()

	manager := &ScanManager{
		ctx: ctx, currentScanID: "cms-fc", apiBaseURL: api.URL, apiHTTPClient: api.Client(),
		scanUpdater: &ScanUpdater{kvStore: kv, keyed: true}, kvStore: kv, logger: &memoryScanLogger{},
		scribe: &scribeRuntime{catalog: catalog, runner: runner},
	}
	var profile Template
	raw := fmt.Appendf(nil, `{
		"id":"cms-fc","name":"CMS fail closed","type":"custom",
		"enabled_scripts":["scribe:cms-release"],
		"scan_options":{"scan_types":["vulnerability"]},
		"scribe_policy_args":{"cms-release":{
			"endpoint_ip":"127.0.0.1","endpoint_port":%d,"product":"wordpress"}}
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

	host := sirius.Host{IP: "127.0.0.1", Ports: []sirius.Port{{Number: port, Protocol: "tcp", State: "open", ServiceName: "http"}}}
	reports := inventoryReportTally{}
	manager.forHostPorts("").runScribePhase(ctx, host.IP, host, nil, nil, &reports)
	if len(submitted) != 0 {
		t.Fatalf("unexpected submission in fail-closed mode: %+v", <-submitted)
	}
	if reports != (inventoryReportTally{}) {
		t.Fatalf("unexpected non-zero reports tally in fail-closed mode: %+v", reports)
	}
	if hits.Load() != 0 {
		t.Fatalf("expected 0 HTTP requests when release comparator absent, got %d", hits.Load())
	}
}
