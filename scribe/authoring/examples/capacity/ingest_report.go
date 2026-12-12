// Posts scanner bodies through the real AddHostWithSource handler into a
// disposable PostgreSQL and counts the active Scribe associations.
//go:build ignore

package main

import (
	"bytes"
	"fmt"
	"io"
	"net/http/httptest"
	"os"
	"time"

	"github.com/SiriusScan/go-api/sirius/migrate"
	"github.com/SiriusScan/go-api/sirius/postgres"
	"github.com/SiriusScan/sirius-api/handlers"
	"github.com/gofiber/fiber/v2"
)

func check(err error) {
	if err != nil {
		panic(err)
	}
}

func main() {
	db := postgres.GetDB()
	check(migrate.Up(db))
	app := fiber.New(fiber.Config{BodyLimit: 16 << 20})
	app.Post("/host/with-source", handlers.AddHostWithSource)
	for _, path := range os.Args[1:] {
		payload, err := os.ReadFile(path)
		check(err)
		req := httptest.NewRequest("POST", "/host/with-source", bytes.NewReader(payload))
		req.Header.Set("Content-Type", "application/json")
		start := time.Now()
		resp, err := app.Test(req, -1)
		check(err)
		body, _ := io.ReadAll(resp.Body)
		elapsed := time.Since(start)
		if resp.StatusCode != 200 {
			panic(fmt.Sprintf("%s: %d %s", path, resp.StatusCode, body))
		}
		var active, rows int64
		check(db.Raw(`SELECT count(*) FROM host_vulnerabilities hv JOIN vulnerabilities v ON v.id = hv.vulnerability_id
			WHERE hv.source = 'scribe' AND hv.status = 'active' AND v.v_id LIKE 'SCRIBE-CONDITION-FAMILY-PREDICATE-%'`).Scan(&active).Error)
		check(db.Raw(`SELECT count(*) FROM host_vulnerabilities`).Scan(&rows).Error)
		fmt.Printf("%s bytes=%d ms=%.1f active_scribe=%d junction_rows=%d\n", path[len(path)-15:], len(payload), float64(elapsed.Microseconds())/1000, active, rows)
	}
}
