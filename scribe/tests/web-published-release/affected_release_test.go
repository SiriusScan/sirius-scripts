package scan

// Affected-release review fixtures for web-published-release. These cases were
// ported from the cms-release module fixture (sirius-scripts PR #58) when that
// module was folded into web-published-release, and keep its expected
// SIRIUS-REVIEW-<CVE> sets unchanged.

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

const reviewModuleID = "web-published-release"
const reviewDrupalEOLVID = "SCRIBE-WEB-PUBLISHED-RELEASE-DRUPAL-CORE-EOL"

var reviewPathArg = map[string]string{
	"wordpress":  "wordpress_path",
	"drupal":     "drupal_path",
	"joomla":     "joomla_manifest_path",
	"phpmyadmin": "phpmyadmin_path",
}

func reviewRuntime(t *testing.T) (*scribe.Catalog, *scribe.Runner) {
	t.Helper()
	t.Setenv("SIRIUS_API_KEY", "fixture-key")
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	catalog := scribe.NewCatalog(os.Getenv("WEB_RELEASE_REPO"), nil)
	if err := catalog.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(runner.Close)
	return catalog, runner
}

func reviewProfile(t *testing.T, args map[string]any) Template {
	t.Helper()
	raw, err := json.Marshal(map[string]any{
		"enabled_scripts":    []string{"scribe:" + reviewModuleID},
		"scribe_policy_args": map[string]any{reviewModuleID: args},
	})
	if err != nil {
		t.Fatal(err)
	}
	var profile Template
	if err := json.Unmarshal(raw, &profile); err != nil {
		t.Fatal(err)
	}
	return profile
}

func reviewSelection(port int, args map[string]string) scribe.Selection {
	policy := map[string]json.RawMessage{
		"endpoint_ip":   json.RawMessage(`"127.0.0.1"`),
		"endpoint_port": json.RawMessage(strconv.Itoa(port)),
	}
	for key, value := range args {
		policy[key] = json.RawMessage(value)
	}
	return scribe.Selection{IDs: []string{reviewModuleID}, PolicyArgs: scribe.ProfilePolicyArgs{reviewModuleID: policy}}
}

func TestWebPublishedReleaseAffectedReview(t *testing.T) {
	ctx := context.Background()
	catalog, runner := reviewRuntime(t)

	wp471HTML := `<!DOCTYPE html><html><head><meta name="generator" content="WordPress 4.7.1" /></head><body>Welcome</body></html>`
	wp441HTML := `<!DOCTYPE html><html><head><meta name="generator" content="WordPress 4.4.1" /></head><body>Welcome</body></html>`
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
	drupal9FooterHTML := `<!DOCTYPE html><html><head></head><body><footer>Powered by Drupal 9.5.11</footer></body></html>`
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
	wpPrereq := map[string]bool{
		"CVE-2017-1001000": true, "CVE-2017-8295": true, "CVE-2017-9062": true,
		"CVE-2017-9065": true, "CVE-2020-28033": true, "CVE-2020-28036": true,
	}
	// WordPress 4.4.1 matches the most rules of any cataloged release (29),
	// which exercises the module's finding and output budgets.
	wp441Expected := []string{
		"CVE-2012-6707", "CVE-2016-2222", "CVE-2016-4029", "CVE-2016-5832", "CVE-2016-5835",
		"CVE-2016-5836", "CVE-2016-5837", "CVE-2016-5838", "CVE-2016-5839", "CVE-2017-14719",
		"CVE-2017-14723", "CVE-2017-16510", "CVE-2017-5487", "CVE-2017-5491", "CVE-2017-5493",
		"CVE-2017-5610", "CVE-2017-5611", "CVE-2017-8295", "CVE-2017-9062", "CVE-2017-9065",
		"CVE-2017-9066", "CVE-2018-20151", "CVE-2018-6389", "CVE-2019-17671", "CVE-2020-28032",
		"CVE-2020-28033", "CVE-2020-28035", "CVE-2020-28036", "CVE-2020-28037",
	}
	wp441Prereq := map[string]bool{
		"CVE-2017-8295": true, "CVE-2017-9062": true, "CVE-2017-9065": true,
		"CVE-2020-28033": true, "CVE-2020-28036": true,
	}

	for _, tc := range []struct {
		name          string
		product       string
		path          string
		status        int
		contentType   string
		headers       map[string]string
		body          string
		wrongPort     bool
		wantCVEs      []string
		wantObserved  string
		wantPrereqUnv map[string]bool
		wantEOL       bool
	}{
		{name: "wordpress 4.7.1 multi-cve with mixed prerequisites", product: "wordpress", path: "/", contentType: "text/html; charset=utf-8",
			body: wp471HTML, wantCVEs: wp471Expected, wantObserved: "4.7.1", wantPrereqUnv: wpPrereq},
		{name: "wordpress 4.7 RSS feed normalizes to 4.7.0", product: "wordpress", path: "/feed/", contentType: "application/rss+xml; charset=utf-8",
			body: wp47RSS, wantCVEs: wp47Expected, wantObserved: "4.7.0", wantPrereqUnv: wpPrereq},
		{name: "wordpress 4.4.1 largest matched set", product: "wordpress", path: "/", contentType: "text/html",
			body: wp441HTML, wantCVEs: wp441Expected, wantObserved: "4.4.1", wantPrereqUnv: wp441Prereq},
		{name: "wordpress 6.3.1 affected boundary", product: "wordpress", path: "/", contentType: "text/html",
			body: wp631HTML, wantCVEs: []string{"CVE-2023-5561"}, wantObserved: "6.3.1"},
		{name: "wordpress 6.3.2 patched clean", product: "wordpress", path: "/", contentType: "text/html", body: wp632HTML},
		{name: "wordpress bare generator rejected", product: "wordpress", path: "/", contentType: "text/html", body: wpBareHTML},
		{name: "wordpress html comment generator ignored", product: "wordpress", path: "/", contentType: "text/html", body: wpCommentHTML},
		{name: "drupal 11.4.12 multi-cve changelog", product: "drupal", path: "/CHANGELOG.txt", contentType: "text/plain; charset=utf-8",
			headers: map[string]string{"X-Generator": "Drupal 11 (https://www.drupal.org)"}, body: drupal11412Changelog,
			wantCVEs: []string{"CVE-2026-132165", "CVE-2026-136716"}, wantObserved: "11.4.12"},
		{name: "drupal 11.4.13 boundary changelog", product: "drupal", path: "/CHANGELOG.txt", contentType: "text/plain",
			body: drupal11413Changelog, wantCVEs: []string{"CVE-2026-136716"}, wantObserved: "11.4.13"},
		{name: "drupal 11.4.14 patched clean", product: "drupal", path: "/CHANGELOG.txt", contentType: "text/plain", body: drupal11414Changelog},
		{name: "drupal 7.57 legacy changelog multi-cve", product: "drupal", path: "/CHANGELOG.txt", contentType: "text/plain", body: drupal757Changelog,
			wantCVEs:     []string{"CVE-2018-7600", "CVE-2018-7602", "CVE-2019-6339", "CVE-2022-25271", "CVE-2022-25275", "CVE-2024-55638", "CVE-2026-132165", "CVE-2026-136716", "CVE-2026-55806"},
			wantObserved: "7.57", wantPrereqUnv: map[string]bool{"CVE-2019-6339": true, "CVE-2022-25275": true}},
		{name: "drupal major-only X-Generator 10 rejected", product: "drupal", path: "/", contentType: "text/html",
			headers: map[string]string{"X-Generator": "Drupal 10 (https://www.drupal.org)"}, body: drupalMajorOnlyHTML},
		{name: "drupal root explicit X.Y.Z accepted when major agrees", product: "drupal", path: "/", contentType: "text/html",
			headers: map[string]string{"X-Generator": "Drupal 10 (https://www.drupal.org)"}, body: drupalExplicitRootHTML,
			wantCVEs: []string{"CVE-2026-132165", "CVE-2026-136716"}, wantObserved: "10.6.21"},
		{name: "drupal 9 lifecycle and review share one response", product: "drupal", path: "/", contentType: "text/html; charset=UTF-8",
			headers: map[string]string{"X-Generator": "Drupal 9 (https://www.drupal.org)"}, body: drupal9FooterHTML,
			wantCVEs: []string{"CVE-2024-55636", "CVE-2024-55637", "CVE-2024-55638", "CVE-2025-13080", "CVE-2025-13083",
				"CVE-2026-132165", "CVE-2026-136716", "CVE-2026-55806", "CVE-2026-9082"},
			wantObserved: "9.5.11", wantEOL: true},
		{name: "joomla 4.2.7 multi-cve manifest xml", product: "joomla", path: "/administrator/manifests/files/joomla.xml", contentType: "application/xml; charset=utf-8",
			body: joomla427XML, wantCVEs: []string{"CVE-2023-23752", "CVE-2023-23755", "CVE-2026-90907", "CVE-2026-90917", "CVE-2026-90918", "CVE-2026-92227"},
			wantObserved: "4.2.7", wantPrereqUnv: map[string]bool{"CVE-2023-23755": true, "CVE-2026-92227": true}},
		{name: "joomla 4.2.8 boundary xml", product: "joomla", path: "/administrator/manifests/files/joomla.xml", contentType: "text/xml",
			body: joomla428XML, wantCVEs: []string{"CVE-2023-23755", "CVE-2026-90907", "CVE-2026-90917", "CVE-2026-90918", "CVE-2026-92227"},
			wantObserved: "4.2.8", wantPrereqUnv: map[string]bool{"CVE-2023-23755": true, "CVE-2026-92227": true}},
		{name: "joomla 5.4.7 affected boundary", product: "joomla", path: "/administrator/manifests/files/joomla.xml", contentType: "application/xml",
			body: joomla547XML, wantCVEs: []string{"CVE-2026-90907", "CVE-2026-90917", "CVE-2026-90918", "CVE-2026-92227"},
			wantObserved: "5.4.7", wantPrereqUnv: map[string]bool{"CVE-2026-92227": true}},
		{name: "joomla 5.4.8 patched clean", product: "joomla", path: "/administrator/manifests/files/joomla.xml", contentType: "application/xml", body: joomla548XML},
		{name: "joomla non-core extension xml rejected", product: "joomla", path: "/administrator/manifests/files/joomla.xml", contentType: "application/xml", body: joomlaThirdPartyXML},
		{name: "phpmyadmin 4.9.0 multi-cve", product: "phpmyadmin", path: "/", contentType: "text/html", body: pma490HTML,
			wantCVEs: []string{"CVE-2019-11768", "CVE-2019-18622", "CVE-2020-26935"}, wantObserved: "4.9.0"},
		{name: "phpmyadmin 4.9.0.1 4-part boundary", product: "phpmyadmin", path: "/", contentType: "text/html", body: pma4901HTML,
			wantCVEs: []string{"CVE-2019-18622", "CVE-2020-26935"}, wantObserved: "4.9.0.1"},
		{name: "phpmyadmin 4.6.2 workbook coalesced multi-cve", product: "phpmyadmin", path: "/", contentType: "text/html", body: pma462HTML,
			wantCVEs:     []string{"CVE-2016-5702", "CVE-2016-5703", "CVE-2016-5706", "CVE-2016-5730", "CVE-2016-5734", "CVE-2016-5739", "CVE-2016-6606", "CVE-2016-6611", "CVE-2019-11768", "CVE-2019-18622", "CVE-2019-6798"},
			wantObserved: "4.6.2", wantPrereqUnv: map[string]bool{"CVE-2016-5702": true, "CVE-2016-5730": true}},
		{name: "phpmyadmin 5.0.3 patched clean", product: "phpmyadmin", path: "/", contentType: "text/html", body: pma503HTML},
		{name: "phpmyadmin bare title rejected", product: "phpmyadmin", path: "/", contentType: "text/html", body: pmaBareHTML},
		{name: "phpmyadmin 2-part branch-only rejected", product: "phpmyadmin", path: "/", contentType: "text/html", body: pmaTwoPartHTML},
		{name: "cross-product mismatch wordpress served to joomla", product: "joomla", path: "/", contentType: "text/html", body: wp471HTML},
		{name: "cross-product mismatch joomla xml served to wordpress", product: "wordpress", path: "/", contentType: "application/xml", body: joomla427XML},
		{name: "cross-product mismatch phpmyadmin served to drupal", product: "drupal", path: "/", contentType: "text/html", body: pma490HTML},
		{name: "cross-product mismatch drupal served to phpmyadmin", product: "phpmyadmin", path: "/", contentType: "text/plain",
			headers: map[string]string{"X-Generator": "Drupal 10"}, body: drupal11412Changelog},
		{name: "backport rejected wordpress deb", product: "wordpress", path: "/", contentType: "text/html", body: wpBackportHTML},
		{name: "backport rejected drupal ubuntu", product: "drupal", path: "/CHANGELOG.txt", contentType: "text/plain", body: drupalBackportChangelog},
		{name: "backport rejected joomla el8", product: "joomla", path: "/administrator/manifests/files/joomla.xml", contentType: "application/xml", body: joomlaBackportXML},
		{name: "backport rejected phpmyadmin deb", product: "phpmyadmin", path: "/", contentType: "text/html", body: pmaBackportHTML},
		{name: "prerelease rejected wordpress rc1", product: "wordpress", path: "/", contentType: "text/html", body: wpPrereleaseHTML},
		{name: "prerelease rejected drupal beta1", product: "drupal", path: "/CHANGELOG.txt", contentType: "text/plain", body: drupalPrereleaseChangelog},
		{name: "prerelease rejected joomla alpha1", product: "joomla", path: "/administrator/manifests/files/joomla.xml", contentType: "application/xml", body: joomlaPrereleaseXML},
		{name: "prerelease rejected phpmyadmin dev", product: "phpmyadmin", path: "/", contentType: "text/html", body: pmaPrereleaseHTML},
		{name: "truncated oversized body inconclusive", product: "wordpress", path: "/", contentType: "text/html",
			body: wp471HTML + strings.Repeat("<!-- pad -->\n", 66000)},
		{name: "unauthenticated status inconclusive", product: "wordpress", path: "/", status: http.StatusUnauthorized, contentType: "text/html", body: wp471HTML},
		{name: "wrong endpoint skipped before dial", product: "wordpress", path: "/", wrongPort: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var hits atomic.Int32
			var badRequest atomic.Value
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				if r.Method != http.MethodGet || r.URL.RequestURI() != tc.path || r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
					badRequest.Store(fmt.Sprintf("got %s %q, want GET %q", r.Method, r.URL.RequestURI(), tc.path))
				}
				for k, v := range tc.headers {
					w.Header().Set(k, v)
				}
				if tc.contentType != "" {
					w.Header().Set("Content-Type", tc.contentType)
				}
				if tc.status != 0 {
					w.WriteHeader(tc.status)
				}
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

			kv := &fakeKVStore{data: map[string]string{"scan:wpr-review": encodeTestScan(t, activeTestScan("wpr-review", 1))}}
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

			selectedPort := port
			if tc.wrongPort {
				selectedPort = 1
			}
			profile := reviewProfile(t, map[string]any{
				"endpoint_ip": "127.0.0.1", "endpoint_port": selectedPort,
				reviewPathArg[tc.product]: tc.path, "review_affected_releases": true,
			})
			rt := &scribeRuntime{catalog: catalog, runner: runner}
			manager := &ScanManager{
				ctx: ctx, currentScanID: "wpr-review", apiBaseURL: api.URL, apiHTTPClient: api.Client(),
				scanUpdater: &ScanUpdater{kvStore: kv, keyed: true}, kvStore: kv, logger: &memoryScanLogger{},
				scribe: rt, admittedScanPlan: admit(t, profile, rt),
			}
			host := sirius.Host{IP: "127.0.0.1", Ports: []sirius.Port{
				{Number: port, Protocol: "tcp", State: "open", ServiceName: "http"},
				{Number: decoyPort, Protocol: "tcp", State: "open", ServiceName: "http"},
			}}
			manager.runScribePhase(ctx, host.IP, host, nil, nil, &inventoryReportTally{})

			if msg := badRequest.Load(); msg != nil {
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
				t.Fatalf("expected exactly 1 HTTP GET, got %d", hits.Load())
			}

			if len(tc.wantCVEs) == 0 && !tc.wantEOL {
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

			gotCVEs := []string{}
			eolCount := 0
			for i, rec := range req.Host.Vulnerabilities {
				if rec.VID == reviewDrupalEOLVID {
					eolCount++
					fm, _ := rec.Metadata["finding_metadata"].(map[string]any)
					if rec.CVEID != "" || fm["release_major"] != float64(9) || fm["release_precision"] != "major" || fm["release"] != nil {
						t.Fatalf("unexpected lifecycle record: %+v", rec)
					}
					continue
				}
				if !strings.HasPrefix(rec.VID, "SIRIUS-REVIEW-CVE-") {
					t.Fatalf("finding[%d] VID = %q, want SIRIUS-REVIEW-CVE-*", i, rec.VID)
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
				if rec.Metadata["port"] != float64(port) || rec.Metadata["protocol"] != "tcp" || rec.Metadata["module_id"] != reviewModuleID {
					t.Fatalf("finding[%d] endpoint metadata mismatch: %#v", i, rec.Metadata)
				}
				dataBytes, err := json.Marshal(rec.Metadata["data"])
				if err != nil {
					t.Fatal(err)
				}
				if len(dataBytes) >= 4096 || strings.Contains(string(dataBytes), "omitted") {
					t.Fatalf("finding[%d] metadata.data size %d: %s", i, len(dataBytes), dataBytes)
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
				} else if fm["match_outcome"] != "matched" || fm["match_reason"] != "release_in_range" {
					t.Fatalf("finding[%d] (%s) expected matched/release_in_range, got %#v", i, cve, fm)
				}
				gotCVEs = append(gotCVEs, cve)
			}
			if tc.wantEOL != (eolCount == 1) || eolCount > 1 {
				t.Fatalf("lifecycle records=%d wantEOL=%t", eolCount, tc.wantEOL)
			}
			sort.Strings(gotCVEs)
			want := append([]string(nil), tc.wantCVEs...)
			sort.Strings(want)
			if !reflect.DeepEqual(gotCVEs, want) {
				t.Fatalf("matched CVEs mismatch:\n got: %v\nwant: %v", gotCVEs, want)
			}
		})
	}

	t.Run("lifecycle-only drupal profile emits no review records", func(t *testing.T) {
		var hits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			w.Header().Set("Content-Type", "text/html; charset=UTF-8")
			w.Header().Set("X-Generator", "Drupal 9 (https://www.drupal.org)")
			fmt.Fprint(w, drupal9FooterHTML)
		}))
		defer srv.Close()
		u, _ := url.Parse(srv.URL)
		port, _ := strconv.Atoi(u.Port())
		records, summary, err := runner.RunForHost(ctx, scribe.HostFacts{IP: "127.0.0.1", Ports: []scribe.PortFact{{Port: port, Protocol: "tcp", State: "open"}}},
			scribe.Selection{IDs: []string{reviewModuleID}, PolicyArgs: scribe.ProfilePolicyArgs{reviewModuleID: {"drupal_path": json.RawMessage(`"/"`)}}})
		if err != nil || summary.Completed != 1 || hits.Load() != 1 {
			t.Fatalf("summary=%+v hits=%d err=%v", summary, hits.Load(), err)
		}
		if len(records) != 1 || records[0].VID != reviewDrupalEOLVID {
			t.Fatalf("unexpected records: %+v", records)
		}
	})

	t.Run("target hints never forge findings when server gives no version", func(t *testing.T) {
		var hits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, wpBareHTML)
		}))
		defer srv.Close()
		u, _ := url.Parse(srv.URL)
		port, _ := strconv.Atoi(u.Port())
		facts := scribe.HostFacts{IP: "127.0.0.1", Ports: []scribe.PortFact{{
			Port: port, Protocol: "tcp", State: "open", Service: "http",
			Product: "WordPress", Version: "4.7.1",
			CPE: []string{"cpe:2.3:a:wordpress:wordpress:4.7.1:*:*:*:*:*:*:*"},
		}}}
		records, summary, err := runner.RunForHost(ctx, facts, reviewSelection(port, map[string]string{
			"wordpress_path": `"/"`, "review_affected_releases": `true`,
		}))
		if err != nil {
			t.Fatal(err)
		}
		if summary.Completed != 1 || summary.Failed != 0 || len(summary.Failures) != 0 || len(records) != 0 || hits.Load() != 1 {
			t.Fatalf("bare WordPress with forged hints: records=%d summary=%+v hits=%d", len(records), summary, hits.Load())
		}
	})
}

// Argument errors are rejected before the module sends any request.
func TestWebPublishedReleaseAffectedReviewArgs(t *testing.T) {
	ctx := context.Background()
	catalog, runner := reviewRuntime(t)

	module, ok := catalog.Lookup(reviewModuleID)
	if !ok {
		t.Fatal("missing module")
	}
	for _, args := range []map[string]json.RawMessage{
		{"observed_release": json.RawMessage(`"4.7.1"`)},
		{"review": json.RawMessage(`true`)},
		{"product": json.RawMessage(`"wordpress"`)},
		{"review_affected_releases": json.RawMessage(`"yes"`)},
		{"endpoint_port": json.RawMessage(`70000`)},
		{"wordpress_path": json.RawMessage(`"/?ver=1"`)},
	} {
		if _, err := module.ValidatePolicyArgs(args); err == nil {
			t.Fatalf("forged profile arguments admitted: %s", args)
		}
	}
	forged := reviewProfile(t, map[string]any{"wordpress_path": "/", "review_affected_releases": true, "observed_release": "4.7.1"})
	forged.ID, forged.Type = "forged", CustomTemplate
	forged.ScanOptions.ScanTypes = []string{"vulnerability"}
	if _, err := resolveScanPlanWithModules(ctx, ScanOptions{TemplateID: "forged"},
		func(context.Context, string) (*Template, error) { return &forged, nil },
		(&ScanManager{logger: &memoryScanLogger{}, scribe: &scribeRuntime{catalog: catalog, runner: runner}}).scribeResolver(), nil); err == nil ||
		!strings.Contains(err.Error(), "undeclared policy argument") {
		t.Fatalf("forged evidence escaped admission: %v", err)
	}

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><head><meta name="generator" content="WordPress 4.7.1" /></head></html>`)
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())
	facts := scribe.HostFacts{IP: "127.0.0.1", Ports: []scribe.PortFact{{Port: port, Protocol: "tcp", State: "open"}}}
	for name, args := range map[string]map[string]string{
		"review path without opt-in":   {"wordpress_path": `"/"`},
		"review path with opt-in off":  {"phpmyadmin_path": `"/"`, "review_affected_releases": `false`},
		"review on MediaWiki resource": {"siteinfo_path": `"/w/api.php"`, "review_affected_releases": `true`},
		"review on Zabbix resource":    {"zabbix_api_path": `"/api_jsonrpc.php"`, "review_affected_releases": `true`},
		"two resources":                {"wordpress_path": `"/"`, "drupal_path": `"/"`, "review_affected_releases": `true`},
	} {
		records, summary, err := runner.RunForHost(ctx, facts, reviewSelection(port, args))
		if err != nil || len(records) != 0 || summary.Completed != 0 || hits.Load() != 0 {
			t.Fatalf("%s: records=%d summary=%+v hits=%d err=%v", name, len(records), summary, hits.Load(), err)
		}
	}
	unbound := scribe.Selection{IDs: []string{reviewModuleID}, PolicyArgs: scribe.ProfilePolicyArgs{reviewModuleID: {
		"endpoint_ip": json.RawMessage(`"127.0.0.1"`), "wordpress_path": json.RawMessage(`"/"`),
		"review_affected_releases": json.RawMessage(`true`),
	}}}
	if records, summary, err := runner.RunForHost(ctx, facts, unbound); err != nil || len(records) != 0 || summary.Completed != 0 || hits.Load() != 0 {
		t.Fatalf("endpoint_ip without endpoint_port: records=%d summary=%+v hits=%d err=%v", len(records), summary, hits.Load(), err)
	}
}

// TestWebPublishedReleaseReviewFailClosed runs against a scanner without the
// release comparator (app-scanner main). An affected-release review must not
// dial or report anything there, including the Drupal lifecycle read it shares.
func TestWebPublishedReleaseReviewFailClosed(t *testing.T) {
	ctx := context.Background()
	catalog, runner := reviewRuntime(t)

	for _, tc := range []struct{ name, arg string }{
		{"wordpress", "wordpress_path"},
		{"drupal with shared lifecycle read", "drupal_path"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var hits atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				w.Header().Set("Content-Type", "text/html")
				w.Header().Set("X-Generator", "Drupal 9 (https://www.drupal.org)")
				fmt.Fprint(w, `<html><head><meta name="generator" content="WordPress 4.7.1" /></head><body>Drupal 9.5.11</body></html>`)
			}))
			defer srv.Close()
			u, _ := url.Parse(srv.URL)
			port, _ := strconv.Atoi(u.Port())

			facts := scribe.HostFacts{IP: "127.0.0.1", Ports: []scribe.PortFact{{Port: port, Protocol: "tcp", State: "open", Service: "http"}}}
			records, summary, err := runner.RunForHost(ctx, facts, reviewSelection(port, map[string]string{
				tc.arg: `"/"`, "review_affected_releases": `true`,
			}))
			if err != nil {
				t.Fatal(err)
			}
			if summary.Failed != 0 || len(summary.Failures) != 0 || summary.Completed != 1 || len(records) != 0 {
				t.Fatalf("fail-closed RunForHost: records=%d summary=%+v", len(records), summary)
			}

			kv := &fakeKVStore{data: map[string]string{"scan:wpr-fc": encodeTestScan(t, activeTestScan("wpr-fc", 1))}}
			submitted := make(chan SourcedHostRequest, 4)
			api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var request SourcedHostRequest
				if err := json.NewDecoder(r.Body).Decode(&request); err == nil {
					submitted <- request
				}
				w.WriteHeader(http.StatusOK)
			}))
			defer api.Close()
			profile := reviewProfile(t, map[string]any{
				"endpoint_ip": "127.0.0.1", "endpoint_port": port, tc.arg: "/", "review_affected_releases": true,
			})
			rt := &scribeRuntime{catalog: catalog, runner: runner}
			manager := &ScanManager{
				ctx: ctx, currentScanID: "wpr-fc", apiBaseURL: api.URL, apiHTTPClient: api.Client(),
				scanUpdater: &ScanUpdater{kvStore: kv, keyed: true}, kvStore: kv, logger: &memoryScanLogger{},
				scribe: rt, admittedScanPlan: admit(t, profile, rt),
			}
			host := sirius.Host{IP: "127.0.0.1", Ports: []sirius.Port{{Number: port, Protocol: "tcp", State: "open", ServiceName: "http"}}}
			reports := inventoryReportTally{}
			manager.runScribePhase(ctx, host.IP, host, nil, nil, &reports)
			if len(submitted) != 0 {
				t.Fatalf("unexpected submission in fail-closed mode: %+v", <-submitted)
			}
			if reports != (inventoryReportTally{}) {
				t.Fatalf("unexpected non-zero reports tally in fail-closed mode: %+v", reports)
			}
			if hits.Load() != 0 {
				t.Fatalf("expected 0 HTTP requests when the release comparator is absent, got %d", hits.Load())
			}
		})
	}
}
