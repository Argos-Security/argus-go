package main

import (
	"log"
	"net/http"
	"os"
	"sync"

	"github.com/gin-gonic/gin"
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
		var body struct{ Text string `json:"text"` }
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
