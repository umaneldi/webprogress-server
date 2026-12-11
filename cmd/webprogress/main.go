// Command webprogress runs the webprogress server: a token-authenticated update
// ingest endpoint plus an OIDC-guarded live dashboard, on port 8775.
package main

import (
	"flag"
	"log/slog"
	"net/http"
	"os"

	"github.com/ydethe/webprogress/internal/server"
)

func main() {
	healthcheck := flag.Bool("healthcheck", false, "probe the local /health endpoint and exit 0 (ok) or 1 (fail)")
	noauth := flag.Bool("noauth", false, "disable authentication entirely (testing only): no OIDC login, and ingest needs no token")
	flag.Parse()
	// All logs go to stdout as one JSON object per line (time, level, msg, plus
	// structured attributes) so a collector such as Vector can parse them with
	// parse_json. slog.SetDefault also routes the standard log package (and so any
	// library output) through the same handler.
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, nil)))

	if *healthcheck {
		os.Exit(runHealthcheck())
	}

	if err := server.Run(*noauth); err != nil {
		slog.Error("server stopped", "err", err)
		os.Exit(1)
	}
}

// runHealthcheck lets the container healthcheck probe liveness without curl, so
// the image can stay on a minimal distroless base.
func runHealthcheck() int {
	resp, err := http.Get("http://127.0.0.1:" + server.Port + "/health")
	if err != nil {
		slog.Error("healthcheck failed", "err", err)
		return 1
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		slog.Error("healthcheck failed", "status", resp.StatusCode)
		return 1
	}
	return 0
}
