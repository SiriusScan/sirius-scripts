package scan

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"testing"

	"github.com/SiriusScan/app-scanner/internal/scribe"
)

// Runs as an overlay in Community app-scanner (profile argument support required).
func TestCrossDomainSavedProfile(t *testing.T) {
	const flash = "<cross-domain-policy><allow-access-from domain=\"*\"/></cross-domain-policy>"
	const silverlight = "<access-policy><cross-domain-access><policy><allow-from><domain uri=\"*\"/></allow-from><grant-to><resource path=\"/\"/></grant-to></policy></cross-domain-access></access-policy>"
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.Header().Set("Content-Type", "application/xml")
		switch r.URL.Path {
		case "/crossdomain.xml":
			fmt.Fprint(w, flash)
		case "/clientaccesspolicy.xml":
			fmt.Fprint(w, silverlight)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	addr := server.Listener.Addr().(*net.TCPAddr)
	facts := scribe.HostFacts{IP: addr.IP.String(), Ports: []scribe.PortFact{{Port: addr.Port, Protocol: "tcp", State: "open", Service: "http"}}}
	catalog := scribe.NewCatalog(os.Getenv("CROSS_DOMAIN_REPO"), nil)
	if err := catalog.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()
	var profile Template
	if err := json.Unmarshal([]byte(`{"enabled_scripts":["scribe:http-cross-domain"],"scribe_policy_args":{"http-cross-domain":{"policy_id":"restricted","vantage_class":"loopback","require_no_wildcard_origins":true}}}`), &profile); err != nil {
		t.Fatal(err)
	}
	resolver := &scribeRuntime{catalog: catalog, runner: runner}
	plan := admit(t, profile, resolver)
	selection := scribe.Selection{IDs: plan.scribeSelection, PolicyArgs: plan.scribePolicyArgs}
	rows, summary, err := runner.RunForHost(t.Context(), facts, selection)
	if err != nil || summary.Completed != 1 || len(rows) != 2 || requests.Load() != 2 {
		t.Fatalf("summary=%+v rows=%d requests=%d err=%v", summary, len(rows), requests.Load(), err)
	}
	want := map[string]string{"SCRIBE-HTTP-CROSS-DOMAIN-FLASH-WILDCARD": "crossdomain", "SCRIBE-HTTP-CROSS-DOMAIN-SILVERLIGHT-WILDCARD": "clientaccesspolicy"}
	for _, row := range rows {
		doc, ok := want[row.VID]
		fields, _ := row.Metadata["finding_metadata"].(map[string]any)
		if !ok || fields["document_type"] != doc || fields["policy_id"] != "restricted" || fields["vantage_class"] != "loopback" || fields["wildcard_origin"] != true {
			t.Fatalf("unexpected mapped finding %s: %+v", row.VID, fields)
		}
		delete(want, row.VID)
	}
	profile.ScribePolicyArgs = nil
	noPolicy := admit(t, profile, resolver)
	rows, summary, err = runner.RunForHost(t.Context(), facts, scribe.Selection{IDs: noPolicy.scribeSelection, PolicyArgs: noPolicy.scribePolicyArgs})
	if err != nil || summary.Completed != 1 || len(rows) != 0 {
		t.Fatalf("missing policy produced %+v: %+v %v", rows, summary, err)
	}
}
