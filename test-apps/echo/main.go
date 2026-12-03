package main

import (
	"log"
	"net/http"
	"os"
	"sync"

	"github.com/Argos-Security/argus-go/argos"
	"github.com/Argos-Security/argus-go/middleware"
	"github.com/labstack/echo/v4"
)

type Todo struct {
	ID        int    `json:"id"`
	Text      string `json:"text"`
	Completed bool   `json:"completed"`
}

var (
	todos = []Todo{
		{ID: 1, Text: "Learn Go", Completed: false},
		{ID: 2, Text: "Integrate Argos", Completed: true},
	}
	nextID = 3
	mu     sync.Mutex
)

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func main() {
	apiKey := os.Getenv("ARGOS_API_KEY")
	if apiKey == "" {
		apiKey = "test-key"
	}
	baseURL := envOr("ARGOS_BASE_URL", "http://127.0.0.1:19090")
	envID := envOr("ARGOS_ENVIRONMENT_ID", "11111111-1111-1111-1111-111111111111")
	client, err := argos.NewClient(apiKey,
		argos.WithBaseURL(baseURL),
		argos.WithEnvironmentID(envID),
	)
	if err != nil {
		log.Fatalf("argos: %v", err)
	}
	defer client.Close()

	e := echo.New()
	e.HideBanner = true
	e.Use(middleware.Echo(client, &middleware.EchoMiddlewareConfig{Mode: "sync"}))

	e.GET("/", func(c echo.Context) error {
		return c.JSON(http.StatusOK, map[string]any{"ok": true, "framework": "echo"})
	})
	e.GET("/api/todos", func(c echo.Context) error {
		mu.Lock()
		defer mu.Unlock()
		return c.JSON(http.StatusOK, todos)
	})
	e.POST("/api/todos", func(c echo.Context) error {
		var body struct {
			Text string `json:"text"`
		}
		if err := c.Bind(&body); err != nil {
			return c.JSON(http.StatusBadRequest, map[string]any{"error": "bad_json"})
		}
		mu.Lock()
		todo := Todo{ID: nextID, Text: body.Text}
		nextID++
		todos = append(todos, todo)
		mu.Unlock()
		return c.JSON(http.StatusOK, todo)
	})

	port := getenv("PORT", "8002")
	log.Printf("[echo] http://localhost:%s", port)
	e.Logger.Fatal(e.Start(":" + port))
}

func getenv(k, dflt string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return dflt
}
