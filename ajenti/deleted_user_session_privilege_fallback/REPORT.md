# Ajenti: Deleted user sessions inherit default permissions

- Version: 2.2.19
- Commit: `ec9ca6201ac2fee9bd844b6d7d994a6c50c875f0`
- Repository: https://github.com/ajenti/ajenti

## Prerequisites

A restricted users-provider account has an active session when the administrator deletes the account. The session worker retains its original OS UID.

## Entry point

POST /api/auth-users/config deletes the account; its existing session calls POST /api/terminal/script or POST /api/terminal/create.

## Root cause

UsersAuthenticationProvider.authorize() returns each permission's default when the username is absent from the current users data. Account deletion saves configuration without terminating the active session or worker. The session retains its identity and OS UID while authorization switches from explicit restrictions to permissive defaults.

## Affected code

- [Missing-user permission fallback](source/users_provider.py) (lines 52-63): The provider returns default permissions when the user record is absent.
- [Account removal](source/user_configuration_api.py) (lines 62-82): The configuration handler saves the updated user set and reloads configuration.
- [Session admission](source/session_gate.py) (lines 124-135): The gate checks session activity and age before dispatching the existing session.
- [Session lifetime](source/session_state.py) (lines 55-81): Session lifetime and activity are maintained independently of user-record deletion.
- [Session-to-worker dispatch](source/worker_dispatch.py) (lines 152-173): Existing session requests are routed to the retained worker.
- [Worker identity](source/worker_identity.py) (lines 104-112): The worker assumes its configured identity during startup.
- [Endpoint authorization](source/endpoint_dispatch.py) (lines 46-128): The endpoint wrapper consults the active permission provider.

## Reproduction

Set AJENTI_BASE and fixture administrator credentials. Run `python3 poc/02_deleted_user_session_escalation.py`; the script compares terminal access before and after deletion of the restricted test account.

## Evidence

Before deletion, the restricted session received 403 from terminal/script. After account deletion, the same session retained its identity, obtained an empty profile and executed terminal/script with 200 and uid=0(root). New authentication for the deleted username failed. The UID-1001 control obtained command execution as uid=1001.

[Captured requests and results](evidence.txt).

## Impact

Account deletion leaves a restricted session active and replaces explicit restrictions with default permissions. Command execution occurs under the retained worker UID.
