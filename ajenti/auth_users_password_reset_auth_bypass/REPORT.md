# Ajenti: Password-management authorization bypass in the users provider

- Version: 2.2.19
- Commit: `ec9ca6201ac2fee9bd844b6d7d994a6c50c875f0`
- Repository: https://github.com/ajenti/ajenti

## Prerequisites

The users authentication provider is enabled. The attacker holds a restricted custom-user session whose worker runs as UID 0. Password-only account takeover targets an account without TOTP.

## Entry point

POST /api/auth-users/password/<username> with a raw password body; POST /api/core/auth for the target account.

## Root cause

handle_api_set_password checks os.getuid() but applies no panel permission decorator or actor-to-target authorization check. Other auth_users configuration handlers enforce explicit authorization. A custom user mapped to UID 0 can therefore update any stored account password even when all panel permissions are false.

## Affected code

- [Password endpoint](source/password_api.py) (lines 23-41): The password handler checks the process UID and writes the selected account password. The configuration handlers in the same file enforce explicit panel permissions.
- [Custom-user authorization](source/users_provider.py) (lines 52-95): The provider applies per-user permissions and maps custom users to configured OS identities.
- [New-user defaults](source/new_user_defaults.js) (lines 98-107): The account creation UI supplies the initial UID value.
- [Panel permission checks](source/permission_checks.py) (lines 258-289): The authorization context manager enforces the selected panel permission.
- [Endpoint dispatch](source/endpoint_dispatch.py) (lines 46-128): The endpoint wrapper dispatches calls and processes authorization failures.

## Reproduction

Set AJENTI_BASE, AJENTI_ROOT_USER and AJENTI_ROOT_PASS for fixture preparation. Run `python3 poc/01_auth_users_password_takeover.py`. Requires requests and a users-provider instance.

## Evidence

The restricted UID-0 user had all 49 panel permissions false. Configuration, terminal, service and filesystem control requests returned 403. Its password-set request returned 200; the target's new password authenticated, and that administrator session executed a terminal script returning uid=0(root) and AUTH_USERS_PASSWORD_TAKEOVER.

[Captured requests and results](evidence.txt).

## Impact

A restricted UID-0 custom user can change other panel users' passwords. A target account without TOTP can be taken over and used for its configured administrative capabilities.

## Related references

- [GHSA-73jv-44c3-j5p2](https://github.com/ajenti/ajenti/security/advisories/GHSA-73jv-44c3-j5p2)
