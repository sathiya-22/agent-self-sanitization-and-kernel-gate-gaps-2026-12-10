# Agent Kernel Gate & Self-Sanitization Prototype

## The Problem
Security and operations teams deploying autonomous agents face severe "day-0" gaps in execution security:
1. **Self-Sanitization Failures:** Agents frequently ingest adversarial prompts, indirect prompt injections, or malicious tool payloads (e.g., path traversal, SSRF payloads in arguments) and fail to sanitize their internal state or conversation memory before propagating context.
2. **Kernel Gate Gaps:** Traditional API gateways sit at the ingress, but lack semantic awareness of agent tool-calling protocols, Multi-Agent Coordination (MCP) handshakes, and runtime state transitions. They cannot block rogue internal steps or malformed tool invocation schemas mid-execution.
3. **Watchdog Wiring:** Setting up synchronous, zero-latency interception rings that can terminate, redact, or sandbox an agent loop requires complex boilerplate.

## Project Shape & Stack Choice
This project is built as a **Go microservice / sidecar proxy** (`agent-kernel-gate`). 
Go was chosen because production agent execution kernels and sidecar security proxies require high throughput, extremely low memory footprints, thread-safe memory state management, and strict zero-allocation parsing where possible. It runs as a transparent kernel gate middleware that inspects tool calls, memory snapshots, and agent transcripts *before* they execute.

## Zero API Key Setup & Usage
This repository ships with a fully deterministic evaluation fixture suite. No API keys are required to build, test, or run the prototype.

### 1. Build and Run Tests
```bash
go test -v ./...
```

### 2. Start the Kernel Gate Server
```bash
go run main.go
```

### 3. Send a Test Payload (Simulated Agent Tool-Call)
In a separate terminal, test a clean payload:
```bash
curl -X POST http://localhost:8080/v1/gate/evaluate \
  -H "Content-Type: application/json" \
  -d @fixtures/clean_request.json
```

Test an adversarial injection / sanitization failure payload:
```bash
curl -X POST http://localhost:8080/v1/gate/evaluate \
  -H "Content-Type: application/json" \
  -d @fixtures/malicious_request.json
```

## Optional Real-LLM Semantic Adapter
While the core kernel gate uses fast deterministic AST and regex sanitization rules, you can optionally wire in the **Google Gemini API** (`google-genai` REST endpoint) to perform deep semantic guardrail evaluation on suspicious memory transcripts.

To enable it:
1. Set your environment variable:
   ```bash
   export GEMINI_API_KEY="your-gemini-api-key"
   ```
2. Enable semantic checking flag when running:
   ```bash
   ENABLE_GEMINI=true go run main.go
   ```
If the key or flag is absent, the gate automatically falls back to local heuristic rules with zero failure.
