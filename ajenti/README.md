# Ajenti

Vulnerability reports, proof-of-concept scripts, captured evidence, and affected source files for Ajenti 2.2.19.

Target commit: `ec9ca6201ac2fee9bd844b6d7d994a6c50c875f0`  
Project: https://github.com/ajenti/ajenti

| Report | Access and configuration |
|---|---|
| [Password-management authorization bypass](auth_users_password_reset_auth_bypass/REPORT.md) | Restricted users-provider session with a UID-0 worker; password-only takeover targets an account without TOTP. |
| [Deleted user sessions inherit default permissions](deleted_user_session_privilege_fallback/REPORT.md) | A restricted users-provider session remains active when the administrator deletes the account. |
| [SysV service path traversal and execution permission bypass](sysv_service_path_traversal_execution/REPORT.md) | Authenticated user and loaded SysV manager; execution uses the worker's OS identity. |

Each report links to its proof-of-concept instructions, captured evidence, and the affected code in its directory. The bundled upstream code retains its MIT license.
