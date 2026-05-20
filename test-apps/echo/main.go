package main

import (
	"log"
	"net/http"
	"os"
	"sync"

	"github.com/labstack/echo/v4"
	"gitlab.com/argossecops/argos-go/argos"
	"gitlab.com/argossecops/argos-go/middleware"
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

func main() {
	apiKey := os.Getenv("ARGOS_API_KEY")
	if apiKey == "" {
		apiKey = "argus_env_f52569707c0778c53a85203022e59a95"
	}
	client, err := argos.NewClient(apiKey)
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
		var body struct{ Text string `json:"text"` }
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
