// Executes the composed condition family through the SDK, maps with the
// scanner's MapResult and writes the host/source body the scanner submits.
//go:build ignore

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"time"

	s "github.com/SiriusScan/app-scanner/internal/scribe"
	"github.com/SiriusScan/go-api/sirius"
	sdk "github.com/SiriusScan/scribe"
	"github.com/SiriusScan/scribe/runtime/lua54"
)

func check(err error) {
	if err != nil {
		panic(err)
	}
}

func main() {
	source, err := os.ReadFile(os.Args[1])
	check(err)
	outDir := os.Args[2]
	rt, err := lua54.NewNative(lua54.Options{})
	check(err)
	e, err := sdk.New(sdk.Options{}, rt)
	check(err)
	module := s.Module{ManifestEntry: s.ManifestEntry{ID: "condition-family", Title: "Condition family fixture", Description: "Synthetic capacity fixture."}}
	for _, arg := range os.Args[3:] {
		n, err := strconv.Atoi(arg)
		check(err)
		task := sdk.Task{Script: sdk.Script{ID: "condition-family", Source: source, Dialect: sdk.Sirius,
			Args: map[string]any{"matched": n}},
			Target: sdk.Target{Host: "127.0.0.1", IP: "127.0.0.1", Port: 443, Protocol: "tcp", State: "open"}}
		var records []sirius.Vulnerability
		var status sdk.Status
		var resultBytes int
		check(e.Run(context.Background(), []sdk.Task{task}, func(r sdk.Result) error {
			status = r.Status
			encoded, _ := json.Marshal(r)
			resultBytes = len(encoded)
			start := time.Now()
			const reps = 200
			for range reps {
				records = s.MapResult(module, r)
			}
			fmt.Fprintf(os.Stderr, "matched=%d map_us=%.1f ", n, float64(time.Since(start).Microseconds())/reps)
			return nil
		}))
		body, err := json.Marshal(map[string]any{"host": sirius.Host{IP: "127.0.0.1", Vulnerabilities: records}, "source": map[string]string{"name": "scribe"}})
		check(err)
		check(os.WriteFile(filepath.Join(outDir, fmt.Sprintf("report-%03d.json", n)), body, 0o600))
		fmt.Fprintf(os.Stderr, "status=%s records=%d result_bytes=%d body_bytes=%d amplification=%.2f\n", status, len(records), resultBytes, len(body), float64(len(body))/float64(max(resultBytes, 1)))
	}
}
