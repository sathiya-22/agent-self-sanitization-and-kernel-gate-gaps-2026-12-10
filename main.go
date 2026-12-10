package main

import (
	"encoding/json"
	"log"
	"net/http"
	"os"

	"agent-kernel-gate/pkg/gate"
)

func main() {
	useGemini := os.Getenv("ENABLE_GEMINI") == "true"
	kernelGate := gate.NewKernelGate(useGemini)

	mux := http.NewServeMux()

	mux.HandleFunc("/v1/gate/evaluate", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}

		var req gate.AgentRequest
		decoder := json.NewDecoder(r.Body)
		if err := decoder.Decode(&req); err != nil {
			http.Error(w, "Bad request payload: "+err.Error(), http.StatusBadRequest)
			return
		}

		evaluation, err := kernelGate.Evaluate(req)
		if err != nil {
			http.Error(w, "Internal kernel error: "+err.Error(), http.StatusInternalServerError)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		if !evaluation.Allowed {
			w.WriteHeader(http.StatusForbidden)
		} else {
			w.WriteHeader(http.StatusOK)
		}

		json.NewEncoder(w).Encode(evaluation)
	})

	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}

	log.Printf("🛡️ Agent Kernel Gate running on port %s (Gemini Semantic Guard enabled: %v)", port, useGemini)
	if err := http.ListenAndServe(":"+port, mux); err != nil {
		log.Fatalf("Server failed to start: %v", err)
	}
}
