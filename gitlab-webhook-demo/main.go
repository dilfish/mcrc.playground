package main

import (
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
)

const (
	DefaultPort  = "8080"
	DefaultToken = "your-secret-token"
)

type WebhookPayload struct {
	ObjectKind string                 `json:"object_kind"`
	EventName  string                 `json:"event_name"`
	Project    map[string]interface{} `json:"project"`
	Raw        map[string]interface{} `json:"-"`
}

func main() {
	port := os.Getenv("PORT")
	if port == "" {
		port = DefaultPort
	}

	token := os.Getenv("GITLAB_WEBHOOK_TOKEN")
	if token == "" {
		token = DefaultToken
		log.Printf("Warning: Using default token. Set GITLAB_WEBHOOK_TOKEN environment variable for production use.")
	}

	http.HandleFunc("/webhook", webhookHandler(token))
	http.HandleFunc("/health", healthHandler)

	log.Printf("GitLab Webhook Server starting on port %s", port)
	if err := http.ListenAndServe(":"+port, nil); err != nil {
		log.Fatal(err)
	}
}

func webhookHandler(expectedToken string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}

		if !validateToken(r, expectedToken) {
			log.Printf("Invalid token from %s", r.RemoteAddr)
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}

		eventType := r.Header.Get("X-Gitlab-Event")
		eventUUID := r.Header.Get("X-Gitlab-Event-UUID")
		webhookUUID := r.Header.Get("X-Gitlab-Webhook-UUID")
		instance := r.Header.Get("X-Gitlab-Instance")

		log.Printf("Received webhook: event=%s, uuid=%s", eventType, eventUUID)

		body, err := io.ReadAll(r.Body)
		if err != nil {
			log.Printf("Error reading body: %v", err)
			http.Error(w, "Bad request", http.StatusBadRequest)
			return
		}
		defer r.Body.Close()

		var payload WebhookPayload
		if err := json.Unmarshal(body, &payload); err != nil {
			log.Printf("Error parsing JSON: %v", err)
			http.Error(w, "Invalid JSON", http.StatusBadRequest)
			return
		}

		if err := json.Unmarshal(body, &payload.Raw); err != nil {
			log.Printf("Error parsing raw JSON: %v", err)
		}

		fmt.Println("\n=== GitLab Webhook Received ===")
		fmt.Printf("Event Type: %s\n", eventType)
		fmt.Printf("Event UUID: %s\n", eventUUID)
		fmt.Printf("Webhook UUID: %s\n", webhookUUID)
		fmt.Printf("Instance: %s\n", instance)
		fmt.Printf("Object Kind: %s\n", payload.ObjectKind)
		fmt.Printf("Event Name: %s\n", payload.EventName)

		if payload.Project != nil {
			if name, ok := payload.Project["name"].(string); ok {
				fmt.Printf("Project Name: %s\n", name)
			}
		}

		fmt.Println("\nFull Payload:")
		prettyJSON, _ := json.MarshalIndent(payload.Raw, "", "  ")
		fmt.Println(string(prettyJSON))
		fmt.Println("===============================\n")

		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"status":"success"}`))
	}
}

func validateToken(r *http.Request, expectedToken string) bool {
	receivedToken := r.Header.Get("X-Gitlab-Token")
	return subtle.ConstantTimeCompare([]byte(receivedToken), []byte(expectedToken)) == 1
}

func healthHandler(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusOK)
	w.Write([]byte(`{"status":"healthy"}`))
}
