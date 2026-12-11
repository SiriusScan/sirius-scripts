package scan

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"reflect"
	"testing"
	"time"

	"github.com/SiriusScan/app-scanner/internal/scribe"
	"github.com/SiriusScan/go-api/sirius"
)

func startWithRabbitProperties(product, release string) []byte {
	var properties []byte
	appendString := func(key, value string) {
		properties = append(properties, byte(len(key)))
		properties = append(properties, key...)
		properties = append(properties, 'S')
		properties = binary.BigEndian.AppendUint32(properties, uint32(len(value)))
		properties = append(properties, value...)
	}
	if product != "" {
		appendString("product", product)
	}
	if release != "" {
		appendString("version", release)
	}
	appendString("cluster_name", "internal.example.test")
	payload := binary.BigEndian.AppendUint32([]byte{0, 10, 0, 10, 0, 9}, uint32(len(properties)))
	payload = append(payload, properties...)
	payload = append(payload, "\x00\x00\x00\x05PLAIN\x00\x00\x00\x05en_US"...)
	header := binary.BigEndian.AppendUint32([]byte{1, 0, 0}, uint32(len(payload)))
	return append(append(header, payload...), 0xce)
}

func serveRabbitStart(listener *net.TCPListener, frame []byte) error {
	if err := listener.SetDeadline(time.Now().Add(4 * time.Second)); err != nil {
		return err
	}
	conn, err := listener.AcceptTCP()
	if err != nil {
		return err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(4 * time.Second)); err != nil {
		return err
	}
	var header [8]byte
	if _, err := io.ReadFull(conn, header[:]); err != nil {
		return err
	}
	if string(header[:]) != "AMQP\x00\x00\x09\x01" {
		return fmt.Errorf("unexpected protocol header %x", header)
	}
	if _, err := conn.Write(frame); err != nil {
		return err
	}
	if err := conn.CloseWrite(); err != nil {
		return err
	}
	var extra [1]byte
	if n, err := conn.Read(extra[:]); n != 0 || err != io.EOF {
		return fmt.Errorf("expected EOF after greeting, got %d bytes and %v", n, err)
	}
	return nil
}

func TestAMQPServerPropertiesProfile(t *testing.T) {
	ctx := context.Background()
	catalog := scribe.NewCatalog(os.Getenv("AMQP_SERVER_PROPERTIES_REPO"), nil)
	if err := catalog.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()

	moduleID := "amqp-server-properties"
	plan := admit(t, Template{EnabledScripts: []string{"scribe:" + moduleID}},
		&scribeRuntime{catalog: catalog, runner: runner})
	if !reflect.DeepEqual(plan.scribeSelection, []string{moduleID}) {
		t.Fatalf("unexpected plan: %+v", plan)
	}
	for _, tc := range []struct {
		name, product, release, endsOn string
		truncate                       bool
	}{
		{name: "upstream Community support ended", product: "RabbitMQ", release: "4.1.8", endsOn: "2026-01-31"},
		{name: "supported Community track", product: "RabbitMQ", release: "4.4.1", endsOn: "2027-07-31"},
		{name: "forged discovery hints with different wire product", product: "OtherMQ", release: "4.0.9"},
		{name: "forged discovery hints with no wire release", product: "RabbitMQ"},
		{name: "unlisted patch in a known EOL series", product: "RabbitMQ", release: "4.0.99"},
		{name: "downstream-qualified release", product: "RabbitMQ", release: "4.0.9-vendor"},
		{name: "noncanonical release", product: "RabbitMQ", release: "4.0.09"},
		{name: "truncated start", product: "RabbitMQ", release: "4.0.9", truncate: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			port := listener.Addr().(*net.TCPAddr).Port
			reply := startWithRabbitProperties(tc.product, tc.release)
			if tc.truncate {
				reply = reply[:len(reply)-1]
			}
			served := make(chan error, 1)
			go func() { served <- serveRabbitStart(listener, reply) }()

			host := sirius.Host{IP: "127.0.0.1", Ports: []sirius.Port{{
				Number: port, Protocol: "tcp", State: "open", ServiceName: "amqp",
				ServiceProduct: "RabbitMQ", ServiceVersion: "4.0.9",
			}}}
			day := time.Now().UTC().Format(time.DateOnly)
			records, summary, err := runner.RunForHost(ctx, scribeHostFacts(host.IP, host, nil, nil),
				scribe.Selection{IDs: plan.scribeSelection, PolicyArgs: plan.scribePolicyArgs})
			if err != nil || summary.Completed != 1 {
				t.Fatalf("run error %v, summary %+v", err, summary)
			}
			if err := <-served; err != nil {
				t.Fatal(err)
			}
			if err := listener.SetDeadline(time.Now().Add(25 * time.Millisecond)); err != nil {
				t.Fatal(err)
			}
			if extra, err := listener.AcceptTCP(); err == nil {
				extra.Close()
				t.Fatal("unexpected additional AMQP connection")
			} else if timeout, ok := err.(net.Error); !ok || !timeout.Timeout() {
				t.Fatal(err)
			}

			// The test remains valid when the selected supported series ages out.
			wantRecord := tc.endsOn != "" && day > tc.endsOn
			if !wantRecord {
				if len(records) != 0 {
					t.Fatalf("unexpected records: %+v", records)
				}
				return
			}
			if len(records) != 1 || records[0].VID != "SCRIBE-AMQP-SERVER-PROPERTIES-RABBITMQ-EOL" {
				t.Fatalf("unexpected records: %+v", records)
			}
			raw, err := json.Marshal(records[0].Metadata)
			if err != nil {
				t.Fatal(err)
			}
			var mapped map[string]any
			if err := json.Unmarshal(raw, &mapped); err != nil {
				t.Fatal(err)
			}
			want := map[string]any{
				"schema_version": float64(1), "product": "RabbitMQ", "release": tc.release,
				"source_kind": "amqp-connection-start", "support_tier": "upstream-community",
				"end_of_support_date": tc.endsOn, "evaluated_at": day,
				"policy_reviewed_on": "2026-12-11", "upstream_support_ended": true,
			}
			if !reflect.DeepEqual(mapped["finding_metadata"], want) || mapped["port"] != float64(port) ||
				mapped["protocol"] != "tcp" || mapped["module_id"] != moduleID ||
				bytes.Contains(raw, []byte("internal.example.test")) {
				t.Fatalf("mapped evidence: %s", raw)
			}
		})
	}
}
