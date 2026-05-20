package main

import (
	"log"
	"os"
	"sync"

	"github.com/gofiber/fiber/v2"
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

	app := fiber.New(fiber.Config{DisableStartupMessage: true})
	app.Use(middleware.Fiber(client, &middleware.FiberConfig{Mode: "sync"}))

	app.Get("/", func(c *fiber.Ctx) error {
		return c.JSON(fiber.Map{"ok": true, "framework": "fiber"})
	})
	app.Get("/api/todos", func(c *fiber.Ctx) error {
		mu.Lock()
		defer mu.Unlock()
		return c.JSON(todos)
	})
	app.Post("/api/todos", func(c *fiber.Ctx) error {
		var body struct{ Text string `json:"text"` }
		if err := c.BodyParser(&body); err != nil {
			return c.Status(400).JSON(fiber.Map{"error": "bad_json"})
		}
		mu.Lock()
		todo := Todo{ID: nextID, Text: body.Text}
		nextID++
		todos = append(todos, todo)
		mu.Unlock()
		return c.JSON(todo)
	})

	port := getenv("PORT", "8003")
	log.Printf("[fiber] http://localhost:%s", port)
	log.Fatal(app.Listen(":" + port))
}

func getenv(k, dflt string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return dflt
}
