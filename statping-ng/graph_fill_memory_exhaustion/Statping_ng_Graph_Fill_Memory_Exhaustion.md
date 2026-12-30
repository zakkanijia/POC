# Statping-ng Public Graph Endpoint Memory Exhaustion

- **Product / tested version:** Statping-ng v0.93.0
- **Commit:** `c02149f0a5f67fec1e60cfa3537478cd50899b15`
- **Component:** Graph time-series filling, `database.TimeVar.FillMissing()`
- **Type:** Uncontrolled Resource Consumption (CWE-400)
- **Prerequisite:** An initialized instance with an anonymously accessible public service.
- **Status:** CVE candidate; no assigned CVE is recorded in the supplied materials.

## Summary

A single unauthenticated request to a public service's graph endpoint can exhaust application memory. When `fill=true`, the application generates a point for each time bucket specified by the requester, without limiting the generated point count. A large range with a one-second interval requests approximately 4.1 billion points; the recorded process was killed before completing the allocation.

The supplied verification records one anonymous request followed by Docker reporting `OOMKilled:true`, `Running:false`, and exit code 137 in a container capped at 128 MiB. Restarting that container restored service. The demonstrated impact is application denial of service; host-wide exhaustion and effects on other workloads were not tested.

## Root Cause

The demonstrated request path is:

```text
GET /api/services/<public-id>/hits_data
  -> apiServiceDataHandler()
  -> findService() / database.ParseQueries()
  -> GroupQuery.GraphData()
  -> TimeVar.FillMissing(start, end) [fill=true]
```

[`findService()`](https://github.com/statping-ng/statping-ng/blob/c02149f0a5f67fec1e60cfa3537478cd50899b15/handlers/services.go#L20-L31) requires read authentication for a private service; a public service is anonymously reachable. The fixture administrator in the PoC only prepares the lab services and is not a prerequisite for the attack request.

In [`database/grouping.go:117-143`](https://github.com/statping-ng/statping-ng/blob/c02149f0a5f67fec1e60cfa3537478cd50899b15/database/grouping.go#L117-L143), `FillMissing()` repeatedly appends a generated point and advances by the requested interval until the end time is passed:

```go
validSet = append(validSet, &TimeValue{
    Timeframe: currentStr,
    Amount:    amount,
})
current = current.Add(t.g.Group)
if current.After(end) {
    break
}
```

There is no generated-point budget or request-cancellation check in this loop. A small or empty database result still causes allocation for missing buckets. Query parsing checks start/end ordering, but does not cap a valid range or resulting bucket count. The default SQL row limit does not limit these generated points.

The failure and ping graph handlers share the filling routine, but the supplied runtime trigger only exercised `hits_data`. Zero and negative intervals were not dynamically tested and are not claimed as verified trigger variants.

## Reproduction

Requirements: Python 3 and Docker running Linux amd64 containers. Run from this directory:

```bash
python3 prepare_image.py --image statping-ng:0.93.0
python3 poc.py --image statping-ng:0.93.0 --output evidence-rerun
```

`prepare_image.py` downloads the official v0.93.0 executable and builds the accompanying Dockerfile. An existing executable can instead be supplied with `--binary /path/to/statping`. The image-preparation path needs Internet access and was not exercised in the supplied verification, which used an existing lab image:

```bash
python3 poc.py --image mine/statping-ng:local --output evidence-rerun
```

The PoC creates its own container with a random loopback-only port, 128 MiB memory and combined memory/swap limits, one CPU, and automatic restart disabled. It uses `GO_ENV=production` and disables optional Basic authentication, so this finding does not depend on the separate Basic authentication bypass. It performs public/private and fill controls, sends one resource-exhausting request, records OOM state before restarting, checks recovery, and removes its container and anonymous volume. It has no external-target option.

The original verifier and local helper have been combined into `poc.py`; executable hash collection and validation have been removed. This packaging work did not rerun the denial-of-service test.

The recorded anonymous trigger against the disposable lab was:

```http
GET /api/services/8/hits_data?group=1s&start=1&end=4102444800&fill=true HTTP/1.1
Host: 127.0.0.1:<disposable-test-port>
```

Service IDs depend on the fixture. No application cookie, authorization header, or API key was supplied for this request.

## Recorded Results

| Check | Recorded result |
|---|---|
| Anonymous public-service read | 200; `public:true` |
| Huge filled range against a private service | 401 |
| One-hour range, `group=1h&fill=true` | 200; two points |
| Same huge range, `fill=false` | 200 |
| Memory before trigger | 21.73 MiB / 128 MiB |
| One anonymous huge-range `fill=true` request | No HTTP response; disconnect after approximately 1 second |
| Docker state before restart | `OOMKilled:true`, `Running:false`, `ExitCode:137` |
| Restart and `GET /health` | 200; `setup:true` |
| Cleanup | Container and anonymous volume removed |

`evidence.txt` includes all ten HTTP transcripts, the two before/after Docker state records, and essential run metadata. OOM attribution relies on Docker's state record, not merely on a timeout or disconnect. The dynamic port changed after restart; the recorded initial and recovery URLs therefore differ.

Tokens, session cookies, and response secrets were redacted when the evidence was originally saved. Request passwords belong to disposable lab fixtures. Bodies were reformatted/redacted while original Content-Length headers were preserved; these are readable transcripts rather than raw packet captures.

## Impact and Remediation

The confirmed impact is loss of availability of the application container after one anonymous request. Deployment exposure requires a public service and reachable graph endpoint. Other versions, architectures, database backends, and a fixed build have not been established by these materials. No code execution, confidentiality loss, or integrity compromise is demonstrated.

Require a positive interval, cap the time range and generated bucket count before allocation, and enforce the same point budget inside `FillMissing()`. Propagate and check request cancellation. Authentication or network restrictions can limit exposure while a fix is pending; memory limits contain the process but do not correct the allocation defect.

## Files

- `poc.py`: standalone disposable-container verifier, combining the original two scripts.
- `evidence.txt`: merged existing HTTP and Docker evidence.
- `prepare_image.py`, `Dockerfile`: optional image preparation using the [official v0.93.0 release](https://github.com/statping-ng/statping-ng/releases/tag/v0.93.0).
