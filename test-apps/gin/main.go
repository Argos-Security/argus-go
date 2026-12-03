package main

import (
	"log"
	"net/http"
	"os"
	"sync"

	"github.com/Argos-Security/argus-go/argos"
	"github.com/Argos-Security/argus-go/middleware"
	"github.com/gin-gonic/gin"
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

	r := gin.Default()
	r.Use(middleware.Gin(client, &middleware.GinMiddlewareConfig{Mode: "sync"}))

	r.GET("/", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"ok": true, "framework": "gin"})
	})
	r.GET("/api/todos", func(c *gin.Context) {
		mu.Lock()
		defer mu.Unlock()
		c.JSON(http.StatusOK, todos)
	})
	r.POST("/api/todos", func(c *gin.Context) {
		var body struct {
			Text string `json:"text"`
		}
		if err := c.ShouldBindJSON(&body); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "bad_json"})
			return
		}
		mu.Lock()
		todo := Todo{ID: nextID, Text: body.Text}
		nextID++
		todos = append(todos, todo)
		mu.Unlock()
		c.JSON(http.StatusOK, todo)
	})

	port := getenv("PORT", "8001")
	log.Printf("[gin] http://localhost:%s", port)
	r.Run(":" + port)
}

func getenv(k, dflt string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return dflt
}
