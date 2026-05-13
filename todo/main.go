package main

import (
	"log"
	"net/http"
	"os"

	"todo-app/handlers"

	"gitlab.com/argossecops/argos-go/argos"
	"gitlab.com/argossecops/argos-go/middleware"

	"github.com/gin-gonic/gin"
	"github.com/joho/godotenv"
)

func main() {
	godotenv.Load()

	apiKey := os.Getenv("ARGOS_API_KEY")
	if apiKey == "" {
		log.Fatal("ARGOS_API_KEY is required")
	}

	client, err := argos.NewClient(
		apiKey,
		argos.WithBaseURL("http://localhost:7656"),
	)
	if err != nil {
		log.Fatalf("Failed to create argos client: %v", err)
	}
	defer client.Close()

	if err := client.Initialize(); err != nil {
		log.Printf("Warning: client initialization: %v", err)
	}

	router := gin.Default()

	argosConfig := &middleware.GinMiddlewareConfig{
		Mode:           "sync",
		IncludeHeaders: false,
		ExcludePaths:   []string{"/health", "/metrics"},
		IdentityHeader: "X-User-ID",
	}

	router.Use(middleware.Gin(client, argosConfig))

	router.GET("/", func(c *gin.Context) {
		c.File("./public/index.html")
	})

	router.GET("/health", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"status": "ok"})
	})

	todoHandler := handlers.NewTodoHandler()
	router.GET("/todos", todoHandler.GetTodos)
	router.POST("/todos", todoHandler.CreateTodo)
	router.GET("/todos/:id", todoHandler.GetTodo)
	router.PUT("/todos/:id", todoHandler.UpdateTodo)
	router.DELETE("/todos/:id", todoHandler.DeleteTodo)

	log.Println("Server starting on :8081")
	log.Println("Open http://localhost:8081 in your browser")
	if err := router.Run(":8081"); err != nil {
		log.Fatalf("Failed to start server: %v", err)
	}
}
