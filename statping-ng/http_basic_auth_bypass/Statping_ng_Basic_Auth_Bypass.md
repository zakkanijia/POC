# Statping-ng HTTP Basic Authentication Bypass via Empty Credentials

- **Product / tested version:** Statping-ng v0.93.0
- **Commit:** `c02149f0a5f67fec1e60cfa3537478cd50899b15`
- **Component:** HTTP Basic authentication middleware
- **Type:** Improper Authentication (CWE-287)
- **Prerequisite:** Both `AUTH_USERNAME` and `AUTH_PASSWORD` are nonempty.
- **Candidate:** SP-NEW-01; no assigned CVE is recorded in the supplied materials.

## Summary

An unauthenticated remote requester can bypass the configured HTTP Basic authentication gate by sending `Authorization: Basic Og==` (an empty username and password). The router reads the configured credentials into local variables that shadow the package-level variables used by the middleware. Those package-level values remain empty.

On an uninitialized instance, the bypass permits initial setup and administrator account creation. On an initialized instance, separate application session and administrator checks still apply; the Basic header alone does not authenticate an application administrator.

## Root Cause

In [`handlers/routes.go:33–37`](https://github.com/statping-ng/statping-ng/blob/c02149f0a5f67fec1e60cfa3537478cd50899b15/handlers/routes.go#L33-L37), the configured values only control middleware registration:

```go
authUser := utils.Params.GetString("AUTH_USERNAME")
authPass := utils.Params.GetString("AUTH_PASSWORD")
if authUser != "" && authPass != "" {
    r.Use(basicAuthHandler)
}
```

[`handlers/middleware.go:19–63`](https://github.com/statping-ng/statping-ng/blob/c02149f0a5f67fec1e60cfa3537478cd50899b15/handlers/middleware.go#L19-L63) instead compares parsed credentials with package-level `authUser` and `authPass`, both empty strings. `r.BasicAuth()` accepts `Basic Og==` as an explicitly supplied empty pair, so both comparisons succeed. Requests without credentials, with wrong nonempty credentials, and even with the configured nonempty pair return 401 in the recorded test.

[`handlers/setup.go:16–21`](https://github.com/statping-ng/statping-ng/blob/c02149f0a5f67fec1e60cfa3537478cd50899b15/handlers/setup.go#L16-L21) only permits setup before initialization. This limits administrator creation through this route to fresh instances.

## Reproduction

Requirements: Python 3 and Docker running Linux amd64 containers. Run from this directory:

```bash
python3 prepare_image.py --image sp-new-01/statping-ng:0.93.0
python3 poc.py --image sp-new-01/statping-ng:0.93.0 --output evidence-rerun
```

`prepare_image.py` downloads the official v0.93.0 executable and builds the accompanying Dockerfile. Alternatively, supply the matching executable with `--binary /path/to/statping`. The preparation path requires Internet access and was not exercised in the recorded verification.

If the original lab image already exists, use:

```bash
python3 poc.py --image mine/statping-ng:local --output evidence-rerun
```

The PoC creates a fresh container on a randomly allocated loopback port with `GO_ENV=production` and nonempty Basic credentials. It verifies the bypass, performs setup without an application session, logs in with the newly created account, and checks a protected administrator endpoint. It removes its container and anonymous volume afterward. Credentials in the script and evidence are synthetic lab values; saved tokens, API keys and session cookies are redacted. There is no external-target option.

Minimal trigger against that disposable container:

```bash
curl -i -H 'Authorization: Basic Og==' http://127.0.0.1:<test-port>/health
```

## Recorded Results

| Request | Credentials / session | Result |
|---|---|---|
| `GET /health` | None / configured pair / wrong pair | 401 in all three controls |
| `GET /health` | Empty Basic pair | 200; `setup:false` |
| `GET /` | Empty Basic pair | 303 to `/setup` |
| `POST /api/setup` | No Basic credentials | 401 |
| `POST /api/setup` | Empty Basic pair; no application session | 200; setup succeeds |
| `GET /health` | Empty Basic pair, after setup | 200; `setup:true` |
| `GET /api/users/1` | Empty Basic pair; no application session | 401 |
| `POST /api/login` | Empty Basic pair + newly created account | 200; `admin:true` |
| `GET /api/users/1` | Empty Basic pair + new administrator session | 200; `admin:true` |

See `evidence.txt` for the existing run metadata and all twelve request/response transcripts. Its final `/api/users` check concerns a separate, already-public disclosure and is not required for the setup takeover. The recorded result is `VULNERABLE`, with successful cleanup. Evidence bodies were reformatted/redacted; preserved Content-Length headers need not match the displayed bodies. These are readable transcripts, not raw packet captures.

The PoC is based on the original `poc/reproduce.py`, renamed to `poc.py`; executable hash collection has been removed. The report and evidence were consolidated during cleanup; no new runtime test was performed. Other versions and a fixed build have not been established by these materials.

## Impact and Remediation

The direct impact is bypass of the optional outer Basic authentication gate. Administrator takeover additionally requires an uninitialized instance. Separate application authentication remains enforced on the tested protected endpoint after initialization. No operating-system command execution or host compromise is demonstrated.

Pass the configured credentials into a middleware closure and remove the shadowed package-level state. Regression checks should accept the configured pair and reject absent, empty, and wrong credentials. As an interim measure, enforce authentication at a reverse proxy or restrict network access.

## Files

- `poc.py`: original disposable-container reproduction harness.
- `evidence.txt`: merged existing verification metadata and HTTP transcripts.
- `prepare_image.py`, `Dockerfile`: optional image preparation using the [official v0.93.0 release](https://github.com/statping-ng/statping-ng/releases/tag/v0.93.0).
