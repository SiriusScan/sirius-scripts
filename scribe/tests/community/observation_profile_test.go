package scan

import (
	"context"
	"fmt"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/SiriusScan/app-scanner/internal/scribe"
	"github.com/SiriusScan/go-api/sirius"
)

type observationFixtureLogger struct {
	memoryScanLogger
	result map[string]any
}

func (l *observationFixtureLogger) LogToolExecution(_ string, _ string, _ string, _ time.Duration, _ bool, result map[string]any) {
	l.result = result
}

func TestPublishedObservationProfile(t *testing.T) {
	root := os.Getenv("OBSERVATION_REPO")
	ids := []string{
		"http-auth", "http-apache-server-status", "http-robots-txt", "http-bigip-cookie",
		"http-cross-domain-policy", "hadoop-datanode-info", "hadoop-tasktracker-info",
		"http-cors", "http-ls", "hadoop-jobtracker-info", "hadoop-namenode-info",
		"hbase-master-info",
	}
	expected := map[string]int{
		"/master.jsp":             1,
		"/dfshealth.jsp":          1,
		"/jobtracker.jsp":         1,
		"/":                       4,
		"/robots.txt":             1,
		"/server-status":          1,
		"/crossdomain.xml":        1,
		"/clientaccesspolicy.xml": 1,
		"/tasktracker.jsp":        1,
		"/browseDirectory.jsp":    1,
	}
	catalog := scribe.NewCatalog(root, nil)
	if err := catalog.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()
	logger := &observationFixtureLogger{}
	manager := &ScanManager{logger: logger, scribe: &scribeRuntime{catalog: catalog, runner: runner}}
	profile := Template{}
	for _, id := range ids {
		profile.EnabledScripts = append(profile.EnabledScripts, "scribe:"+id)
	}
	plan := admit(t, profile, manager.scribeResolver())
	if !slices.Equal(plan.scribeSelection, ids) || len(plan.droppedScribe) != 0 || len(plan.scriptSelection) != 0 {
		t.Fatalf("admission: selected=%v dropped=%v NSE=%v", plan.scribeSelection, plan.droppedScribe, plan.scriptSelection)
	}
	manager.scribeSelection = plan.scribeSelection
	var mu sync.Mutex
	seen := map[string]int{}
	page, err := os.ReadFile(filepath.Join(root, "scribe/tests/http-apache-server-status/fixtures/positive_basic.html"))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen[r.URL.Path]++
		mu.Unlock()
		if r.Method != "GET" || r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
			t.Errorf("unexpected request method or credential headers")
		}
		switch r.URL.Path {
		case "/":
			w.Header().Set("WWW-Authenticate", "Basic realm=\"fixture\"")
			w.WriteHeader(401)
		case "/robots.txt":
			w.Header().Set("Content-Type", "text/plain")
			fmt.Fprintln(w, "User-agent: *\nDisallow: /fixture")
		case "/crossdomain.xml":
			w.Header().Set("Content-Type", "application/xml")
			fmt.Fprint(w, `<cross-domain-policy><site-control permitted-cross-domain-policies="none"/></cross-domain-policy>`)
		case "/master.jsp":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<html><title>HBase Master</title><h1>HBase Master</h1><h2>Master Attributes</h2>
				<table><tr><td>HBase Version</td><td>2.4.17</td></tr></table></html>`)
		case "/dfshealth.jsp", "/jobtracker.jsp", "/clientaccesspolicy.xml", "/tasktracker.jsp", "/browseDirectory.jsp":
			http.NotFound(w, r)
		case "/server-status":
			w.Header().Set("Content-Type", "text/html")
			w.Write(page)
		default:
			t.Errorf("unexpected path")
		}
	}))
	defer srv.Close()
	ip, portText, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatal(err)
	}
	manager.runScribePhase(context.Background(), ip, sirius.Host{}, nil, []int{port}, nil)
	mu.Lock()
	defer mu.Unlock()
	t.Logf("admitted=%v summary=%v requests=%v", plan.scribeSelection, logger.result, seen)
	if logger.result["completed"] != len(ids) || logger.result["failed"] != 0 || logger.result["records"] != 0 || !maps.Equal(seen, expected) {
		t.Fatal("unexpected phase result")
	}
}
