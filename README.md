# Cyber Findings Explorer

A web app for searching 1,032 investigation findings by entity or notes in Estonian and English. The dashboard highlights matches, filters by type, and opens individual findings with their source links. It also offers case browsing, quality filters, and related sightings.

## Run it

```sh
podman build -t cyber-findings-explorer -f Containerfile .
podman run --rm --name cyber-findings-explorer -p 127.0.0.1:8000:8000 --read-only --security-opt no-new-privileges:true cyber-findings-explorer
```

Open [the dashboard](http://127.0.0.1:8000/). The same Express process serves the UI, the HTTP API under `/api`, and Streamable HTTP MCP at `/mcp`. MCP uses revision `2026-07-28` and exposes `search_findings`, `get_finding` by source ID, and `list_cases`.

To stop the app, press **Ctrl+C** in the terminal running it or run `podman stop cyber-findings-explorer` in another terminal. The `--rm` option removes the stopped container.

If you started the app without `--name`, run `podman ps` and use the container ID shown there with `podman stop <container-id>`.

For local development, use Node.js 24 or newer and pnpm. Run `pnpm install --frozen-lockfile`, then `pnpm start`. Run `pnpm test` for the test suite.

## Example requests

Search English or Estonian text, open all findings with a given source ID, or list the cases.

```sh
curl -sS 'http://127.0.0.1:8000/api/findings?q=sifre%20fail&limit=3'
curl -sS 'http://127.0.0.1:8000/api/findings/id/F-10578'
curl -sS 'http://127.0.0.1:8000/api/cases'
```

In PowerShell, call MCP with the protocol version and method in both the HTTP request and the JSON-RPC message. For tool calls, `Mcp-Name` mirrors the tool name.

```powershell
function Invoke-FindingsMcp($method, $name, $toolArgs) {
    $version = '2026-07-28'
    $headers = @{
        Accept = 'application/json, text/event-stream'
        'MCP-Protocol-Version' = $version
        'Mcp-Method' = $method
    }
    $params = @{
        _meta = @{
            'io.modelcontextprotocol/protocolVersion' = $version
            'io.modelcontextprotocol/clientInfo' = @{ name = 'readme'; version = '1.0.0' }
            'io.modelcontextprotocol/clientCapabilities' = @{}
        }
    }
    if ($name) {
        $headers['Mcp-Name'] = $name
        $params.name = $name
        $params.arguments = $toolArgs
    }
    $body = @{ jsonrpc = '2.0'; id = 1; method = $method; params = $params }
    Invoke-RestMethod 'http://127.0.0.1:8000/mcp' -Method Post `
        -Headers $headers -ContentType 'application/json' `
        -Body ($body | ConvertTo-Json -Depth 8)
}

(Invoke-FindingsMcp 'tools/list').result.tools.name
(Invoke-FindingsMcp 'tools/call' 'search_findings' @{ query = 'sifre fail'; limit = 3 }).result.structuredContent
(Invoke-FindingsMcp 'tools/call' 'get_finding' @{ id = 'F-10578' }).result.structuredContent
(Invoke-FindingsMcp 'tools/call' 'list_cases' @{}).result.structuredContent
```

## Design and data

```mermaid
flowchart TD
    Data["findings.json"]
    UI["Web dashboard"]
    Client["MCP client"]

    subgraph App["Node.js + Express"]
        Import["Startup import"]
        DB[("SQLite + FTS5")]
        Queries["Shared queries"]
        API["HTTP API · /api"]
        MCP["Streamable HTTP MCP · /mcp"]

        Import -->|One transaction| DB
        API <--> Queries
        MCP <--> Queries
        Queries <--> DB
    end

    Data --> Import
    UI <--> API
    Client <--> MCP
```

The startup import validates and normalizes the JSON before writing findings, case links, and the FTS5 index. The dashboard calls `/api`, and MCP clients use Streamable HTTP at `/mcp`.

I started by exploring the raw JSON in an [interactive data audit](docs/findings_data_audit.html). It shows normalized examples by artifact type, timestamp and timezone variations, missing notes, entities that recur across findings and cases, and security payloads in the source data. It pairs those problems with proposed fixes, which helped me decide what to normalize, what to preserve, and where a simpler rule would work for this dataset.

The audit is a snapshot of the exploratory analysis. It counts a wider range of observations, such as missing notes and repeated sightings, than the app's quality flags. The two sets of anomaly counts therefore differ.

I turned those decisions into [domain types and validation rules](src/types.ts), which gave the database, HTTP API, and MCP tools a shared data contract. I designed the model and tables first, then built the queries and interfaces around them. With less than a day for the exercise, I spent most of my time on the model, normalization, and search. I used AI to generate both the audit page and the web dashboard.

The app reads the JSON at startup and imports normalized findings, case links, and search index entries in a single SQLite transaction. SQLite gives the app a normalized store and full text search without a separate database service. The app builds the database in memory at startup for a simple, repeatable demo. The loader also accepts a filesystem path for a new SQLite database. Reimporting data into a running instance would need a separate refresh path.

FTS5 searches entities and notes using case and accent insensitive word prefixes. For example, `ookull` finds `Öökull` while the UI still displays the original spelling. Search does not perform language-specific stemming or translation.

### SQLite schema

```mermaid
erDiagram
    FINDINGS ||--o{ FINDING_CASES : "links by uid"
    FINDINGS ||..|| FINDINGS_FTS : "joined by uid"

    FINDINGS {
        text uid PK
        text id "source ID, indexed"
        text entity
        text type "indexed"
        text inferred_type
        text source_url
        text observed_at "indexed"
        text notes
        text quality_flags "JSON array"
    }
    FINDING_CASES {
        text uid PK, FK "finding UID"
        text case_id PK "indexed"
    }
    FINDINGS_FTS["findings_fts (virtual)"] {
        text uid "finding UID (unindexed)"
        text entity "FTS5"
        text notes "FTS5"
    }
```

**PK** marks columns in the primary key index. **FK** marks the foreign key. The label **indexed** marks a separate SQLite index, and **FTS5** marks a column in the full text index.

`finding_cases.uid` is the finding UID. It references `findings.uid`, the generated UUID that uniquely identifies a finding. `findings.id` stores the original source ID, which can repeat.

`finding_cases.case_id` identifies the linked case. For a finding linked to both `C-104` and `C-122`, `finding_cases` contains two rows with the same `uid` and different `case_id` values. The pair `(uid, case_id)` is the primary key, so each link appears only once. The app lists cases from these links.

#### Indexes

| Index | Columns | Used for |
| --- | --- | --- |
| Primary key (automatic) | `findings.uid` | Exact UID lookup and joining case links or FTS5 matches to the full finding |
| Primary key (automatic) | `finding_cases (uid, case_id)` | Listing cases for a finding and preventing duplicate links |
| `idx_findings_id` | `findings.id` | Lookup by source ID, which can return multiple findings |
| `idx_findings_type` | `findings.type` | Filtering by artifact type |
| `idx_findings_observed_at` | `findings.observed_at` | Sorting by timestamp |
| `idx_finding_cases_case_id` | `finding_cases.case_id` | Looking up findings by case |
| FTS5 full text index | `findings_fts (entity, notes)` | Searching for words and word prefixes across entities and notes |

**Full text search.** `findings_fts` is an FTS5 virtual table. It indexes words in `entity` and `notes` with the `unicode61` tokenizer. A `MATCH` query finds entries in this index, and their unindexed `uid` values link back to the full records in `findings`. The app creates one FTS5 entry per finding during import. [Schema and import](src/db.ts)

- **Identity and cases.** Source IDs can repeat, so each row gets its own generated UUID. Lookup by source ID returns every match. A finding can belong to multiple cases or have no case.
- **Types and timestamps.** The app cleans up type labels and shows an inferred type when there is a clear mismatch. The cleaned collector type remains the filter value. Valid timestamps are converted to UTC.
- **Sources and notes.** Missing or unsafe source URLs display as unavailable. Notes stay as source text and are rendered as text in the browser.

## Screenshots

The dashboard opens with the full dataset, filters, and a detail panel. Click any screenshot to view it at full resolution.

[![Findings dashboard with filters, results, and detail panel](docs/screenshots/dashboard.jpg)](docs/screenshots/dashboard.jpg)

<details>
<summary>Inferred type, blocked source, cases, and FTS5 search</summary>

**Inferred type.** The source labels `zephyr.nimbus@salt-flat.test` as `url`. The app keeps that category and displays **Inferred: email** beside it.

[![URL finding with a prominent inferred email badge](docs/screenshots/inferred-email.jpg)](docs/screenshots/inferred-email.jpg)

**Blocked source.** The detail panel flags an unsafe or malformed source URL and leaves it unlinked.

[![Finding detail with a warning that the source URL was blocked](docs/screenshots/blocked-source.jpg)](docs/screenshots/blocked-source.jpg)

**Cases.** Each case shows its finding count and opens the corresponding filtered list.

[![Case browser with case IDs and finding counts](docs/screenshots/cases.jpg)](docs/screenshots/cases.jpg)

**FTS5 search.** Try `sifre fail`. The app turns the two terms into prefix matches, and the tokenizer ignores accents. Both terms match in “Šifreeritud fail leiti serverist,” and the browser highlights the matching text in the original note.

[![Search for sifre fail highlighting Šifre and fail in Estonian notes](docs/screenshots/fts-search.jpg)](docs/screenshots/fts-search.jpg)

</details>

## Verification and limits

I verified the Podman build and startup, the core dashboard flow, bilingual search, and all three MCP calls. Automated tests cover import, normalization, queries, HTTP routes, and the MCP contract. The UI highlights matches separately from SQLite, so highlights can diverge from the search engine at token boundaries. Security checks received limited testing. The app is designed for local evaluation.
