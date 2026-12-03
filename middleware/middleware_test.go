package middleware_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/go-chi/chi/v5"
	"github.com/gofiber/fiber/v2"
	"github.com/labstack/echo/v4"

	"github.com/Argos-Security/argus-go/argos"
	"github.com/Argos-Security/argus-go/middleware"
)

// backend is a strict-enough Argos API for middleware tests.
func backend() *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/ingest":
			var body struct {
				Payload map[string]interface{} `json:"payload"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			event, _ := body.Payload["event"].(map[string]interface{})
			actor, _ := body.Payload["actor"].(map[string]interface{})
			if event == nil || event["type"] == nil || actor == nil || actor["ip"] == "" {
				w.WriteHeader(400)
				_, _ = w.Write([]byte(`{"error":"event.type is required"}`))
				return
			}
			data, _ := body.Payload["data"].(map[string]interface{})
			reqBody, _ := data["body"].(string)
			if p, _ := event["path"].(string); strings.Contains(strings.ToLower(p), "xss") ||
				strings.Contains(strings.ToLower(reqBody), "<script") {
				w.WriteHeader(403)
				_ = json.NewEncoder(w).Encode(map[string]interface{}{
					"verdict": "BLOCK", "event_id": "evt_block", "reason": "xss",
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"verdict": "ALLOW", "event_id": "evt_allow", "reason": "ok",
			})
		case "/api/v1/admin/blocklist/ip/check", "/api/v1/admin/blocklist/user/check":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"blocked": false})
		default:
			_, _ = w.Write([]byte(`{}`))
		}
	}))
}

func newClient(t *testing.T, url string) *argos.Client {
	t.Helper()
	c, err := argos.NewClient(
		"secret",
		argos.WithBaseURL(url),
		argos.WithEnvironmentID("11111111-1111-1111-1111-111111111111"),
		argos.WithMaxRetries(0),
		argos.WithTimeout(2*time.Second),
		argos.WithFlushInterval(0),
	)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	return c
}

func TestHTTPMiddleware(t *testing.T) {
	srv := backend()
	defer srv.Close()
	client := newClient(t, srv.URL)
	defer client.Close()

	handler := middleware.HTTP(client, &middleware.HTTPConfig{Mode: "sync"})(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) }),
	)

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest("GET", "/ok", nil))
	if rec.Code != 200 || rec.Header().Get("X-Argos-Verdict") != "ALLOW" {
		t.Fatalf("allow: code=%d headers=%v", rec.Code, rec.Header())
	}

	rec = httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/api/todos", strings.NewReader(`{"text":"<script>x</script>"}`))
	req.Header.Set("Content-Type", "application/json")
	handler.ServeHTTP(rec, req)
	if rec.Code != 403 || rec.Header().Get("X-Argos-Verdict") != "BLOCK" {
		t.Fatalf("block: code=%d headers=%v body=%s", rec.Code, rec.Header(), rec.Body.String())
	}
}

func TestHTTPMiddlewareExcludedPath(t *testing.T) {
	srv := backend()
	defer srv.Close()
	client := newClient(t, srv.URL)
	defer client.Close()

	called := false
	handler := middleware.HTTP(client, &middleware.HTTPConfig{Mode: "sync"})(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { called = true }),
	)
	handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/health", nil))
	if !called {
		t.Fatal("excluded path did not reach the handler")
	}
}

func TestGinMiddleware(t *testing.T) {
	gin.SetMode(gin.TestMode)
	srv := backend()
	defer srv.Close()
	client := newClient(t, srv.URL)
	defer client.Close()

	r := gin.New()
	r.Use(middleware.Gin(client, &middleware.GinMiddlewareConfig{Mode: "sync"}))
	r.GET("/ok", func(c *gin.Context) { c.String(200, "ok") })
	r.POST("/api/todos", func(c *gin.Context) { c.String(200, "ok") })

	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest("GET", "/ok", nil))
	if rec.Code != 200 {
		t.Fatalf("allow code=%d", rec.Code)
	}

	rec = httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/api/todos", bytes.NewBufferString(`<script>x</script>`))
	req.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(rec, req)
	if rec.Code != 403 {
		t.Fatalf("block code=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestEchoMiddleware(t *testing.T) {
	srv := backend()
	defer srv.Close()
	client := newClient(t, srv.URL)
	defer client.Close()

	e := echo.New()
	e.Use(middleware.Echo(client, &middleware.EchoMiddlewareConfig{Mode: "sync"}))
	e.GET("/ok", func(c echo.Context) error { return c.String(200, "ok") })
	e.POST("/api/todos", func(c echo.Context) error { return c.String(200, "ok") })

	rec := httptest.NewRecorder()
	e.ServeHTTP(rec, httptest.NewRequest("GET", "/ok", nil))
	if rec.Code != 200 {
		t.Fatalf("allow code=%d", rec.Code)
	}

	rec = httptest.NewRecorder()
	e.ServeHTTP(rec, httptest.NewRequest("POST", "/api/todos", strings.NewReader(`<script>x</script>`)))
	if rec.Code != 403 {
		t.Fatalf("block code=%d", rec.Code)
	}
}

func TestChiMiddleware(t *testing.T) {
	srv := backend()
	defer srv.Close()
	client := newClient(t, srv.URL)
	defer client.Close()

	r := chi.NewRouter()
	r.Use(middleware.Chi(client, &middleware.ChiMiddlewareConfig{Mode: "sync"}))
	r.Get("/ok", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })
	r.Post("/api/todos", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })

	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest("GET", "/ok", nil))
	if rec.Code != 200 {
		t.Fatalf("allow code=%d", rec.Code)
	}

	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest("POST", "/api/todos", strings.NewReader(`<script>x</script>`)))
	if rec.Code != 403 {
		t.Fatalf("block code=%d", rec.Code)
	}
}

func TestFiberMiddleware(t *testing.T) {
	srv := backend()
	defer srv.Close()
	client := newClient(t, srv.URL)
	defer client.Close()

	app := fiber.New(fiber.Config{DisableStartupMessage: true})
	app.Use(middleware.Fiber(client, &middleware.FiberConfig{Mode: "sync"}))
	app.Get("/ok", func(c *fiber.Ctx) error { return c.SendString("ok") })
	app.Post("/api/todos", func(c *fiber.Ctx) error { return c.SendString("ok") })

	resp, err := app.Test(httptest.NewRequest("GET", "/ok", nil), -1)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("allow err=%v status=%v", err, resp)
	}
	_ = resp.Body.Close()

	resp, err = app.Test(httptest.NewRequest("POST", "/api/todos", strings.NewReader(`<script>x</script>`)), -1)
	if err != nil || resp.StatusCode != 403 {
		t.Fatalf("block err=%v status=%v", err, resp)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if !strings.Contains(string(body), "blocked") {
		t.Fatalf("body=%s", body)
	}
}

func TestAsyncQueueFlushedOnClose(t *testing.T) {
	srv := backend()
	defer srv.Close()
	client := newClient(t, srv.URL)

	handler := middleware.HTTP(client, &middleware.HTTPConfig{Mode: "async"})(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) }),
	)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest("GET", "/ok", nil))
	if rec.Header().Get("X-Argos-Reason") != "async_pending" {
		t.Fatalf("headers=%v", rec.Header())
	}
	if err := client.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
}
