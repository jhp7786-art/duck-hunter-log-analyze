# 🦆 Duck Hunter Log Analyzer

Duck Hunter Log Analyzer is an active security analysis pipeline that ingests massive CSV server logs into a local high-performance **DuckDB** database, filters and aggregates data to identify anomalies, and leverages the **Google Gemini API** to generate comprehensive incident reports and mitigation options.

## System Architecture

```mermaid
graph TD
    A[Raw CSV Logs] -->|ingest.py| B[(DuckDB: logs.db)]
    B -->|analyze.py SQL Queries| C[Suspicious Patterns Detected]
    C -->|Context Injection| D[Gemini LLM]
    D -->|Security Report| E[Incident Response Markdown]
```

## Core Modules

- **`ingest.py`:** Handles connection to DuckDB, parses and normalizes massive server logs (CSV), and loads them into structured tables.
- **`analyze.py`:** Runs advanced SQL aggregation queries to isolate anomalies (brute force attacks, SQL injections, path traversals) and feeds findings into Gemini API for professional threat assessments.

## Detection Heuristics

The active pipeline monitors logs for several critical patterns:
1. **Authentication Brute Force:** Identifies IP addresses with multiple login failures in a short time window.
2. **Web Injection Probing:** Flags query strings containing common SQL injection (`UNION SELECT`) or directory traversal (`/etc/passwd`) syntax.
3. **Data Exfiltration:** Monitors for anomalous spikes in payload size and request volume from single IP addresses.

## Getting Started

1. **Setup Dependencies:**
   ```bash
   pip install duckdb google-genai python-dotenv
   ```
2. **Configure Environment:**
   Create a `.env` file:
   ```env
   GEMINI_API_KEY=your_gemini_api_key_here
   ```
3. **Ingest Logs:**
   ```bash
   python ingest.py --csv path/to/logs.csv
   ```
4. **Analyze Anomalies:**
   ```bash
   python analyze.py
   ```

## Development Roadmap

- [x] **Phase 1: Log Generator & SQL Engine:** Designed synthetic log generator and tested query execution performance in DuckDB.
- [ ] **Phase 2: Ingestion Automation (`ingest.py`):** Automate incremental ingestion of raw CSV logs and handle database table indexing.
- [ ] **Phase 3: Threat Analytics (`analyze.py`):** Codify SQL heuristic algorithms and integrate with the Gemini SDK using custom system instructions.
- [ ] **Phase 4: Alerting & Reporting:** Design custom alerting thresholds and output detailed markdown files for security operations centers (SOC).
