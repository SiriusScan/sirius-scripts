package scribe

import (
	"context"
	"os"
	"slices"
	"testing"
)

func TestRegisteredSMBNegotiateModuleEndToEnd(t *testing.T) {
	root := os.Getenv("SMB_CATALOG_REPO")
	if root == "" {
		t.Fatal("SMB_CATALOG_REPO is required")
	}

	catalog := NewCatalog(root, nil)
	if err := catalog.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	mod, ok := catalog.Lookup("smb-negotiate")
	if !ok {
		t.Fatal("smb-negotiate not registered in catalog manifest")
	}
	// smb.negotiate_v1 is used only by the opt-in check_smb1 check.
	if !slices.Equal(mod.Capabilities, []string{CapSMBNegotiate, "smb.negotiate_v1"}) {
		t.Fatalf("capabilities = %v, want [%s smb.negotiate_v1]", mod.Capabilities, CapSMBNegotiate)
	}

	runner, err := NewRunner(catalog, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()

	// 1. Complete legitimate SMB 3.1.1 signing-optional responder (missing policy -> 0 findings).
	optPort, optHits, optCaptured := startLoopbackSMBResponder(t, buildLoopbackSMBNegotiateFrame(0x0311, 0x0001, 0, true))
	// 2. Complete legitimate SMB 3.1.1 signing-required responder.
	reqPort, reqHits, _ := startLoopbackSMBResponder(t, buildLoopbackSMBNegotiateFrame(0x0311, 0x0003, 0, true))
	// 3. Truncated/partial SMB responder.
	truncPort, truncHits, _ := startLoopbackSMBResponder(t, buildLoopbackSMBNegotiateFrame(0x0210, 0x0001, 0, false)[:42])
	// 4. Non-SMB HTTP responder.
	httpPort, httpHits, _ := startLoopbackSMBResponder(t, []byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"))

	facts := HostFacts{
		IP:       "127.0.0.1",
		Hostname: "smb.local",
		Ports: []PortFact{
			{Port: int(optPort), Protocol: "tcp", State: "open", Service: "unknown"},
			{Port: int(reqPort), Protocol: "tcp", State: "open", Service: "microsoft-ds", Product: "Samba", Version: "3.0-signing-optional"},
			{Port: int(truncPort), Protocol: "tcp", State: "open", Service: "microsoft-ds"},
			{Port: int(httpPort), Protocol: "tcp", State: "open", Service: "http"},
		},
	}

	records, summary, err := runner.RunForHost(context.Background(), facts, Selection{IDs: []string{"smb-negotiate"}})
	if err != nil {
		t.Fatal(err)
	}
	if summary.Modules != 1 || summary.Targets != 4 || summary.Completed != 4 || summary.Failed != 0 || summary.Skipped != 0 || len(summary.Unsupported) != 0 {
		t.Fatalf("unexpected summary: %+v", summary)
	}
	if optHits() != 1 || reqHits() != 1 || truncHits() != 1 || httpHits() != 1 {
		t.Fatalf("hits opt=%d req=%d trunc=%d http=%d", optHits(), reqHits(), truncHits(), httpHits())
	}
	reqWire, extra := optCaptured()
	if extra != 0 || len(reqWire) < 104 {
		t.Fatalf("unexpected wire request len=%d extra=%d", len(reqWire), extra)
	}
	// Missing policy must emit zero vulnerability records even on a signing-optional SMB server.
	if len(records) != 0 {
		t.Fatalf("expected 0 records without policy, got %d: %+v", len(records), records)
	}
}
