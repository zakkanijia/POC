# Ajenti: SysV service path traversal bypasses command-execution permissions

- Version: 2.2.19
- Commit: `ec9ca6201ac2fee9bd844b6d7d994a6c50c875f0`
- Repository: https://github.com/ajenti/ajenti

## Prerequisites

The SysV manager is loaded. An authenticated user denied terminal/services permissions can address an executable path. A user with filesystem write permission can prepare a controlled executable; its execution UID is the worker UID.

## Entry point

GET /api/services/manager/sysv/<encoded_service_id> or POST /api/dashboard/widgets-values with a service widget configuration.

## Root cause

SysVServiceManager joins the supplied service_id to /etc/init.d and executes the resulting path with a status argument. It accepts slashes and parent-directory components without containment checks. The service-status GET handler and dashboard widget handler omit the services:manage authorization applied to service action requests, exposing the execution path to restricted users.

## Affected code

- [Service status and action routes](source/service_api.py) (lines 73-135): The status GET route reaches the service manager; service action routes apply explicit authorization.
- [Dashboard widget dispatch](source/dashboard_api.py) (lines 40-60): The widget endpoint dispatches the supplied service widget configuration.
- [Service widget lookup](source/service_widget.py) (lines 16-30): The widget passes the configured manager and service identifiers to get_service().
- [Executable path construction](source/sysv_manager.py) (lines 53-84): get_service() invokes the status action; _run_action() joins service_id to the init directory and executes the resulting path.
- [Service-management permission](source/service_permissions.py) (lines 34-42): The plugin declares the services:manage panel permission.

## Reproduction

Set AJENTI_BASE and fixture administrator credentials. Run `python3 poc/03_sysv_service_id_command_exec.py`; it prepares an executable through the permitted filesystem API and invokes it through both affected entry points.

## Evidence

A restricted account with filesystem read/write permission created an executable fixture. Terminal and service-action controls returned 403. The encoded traversal status request and dashboard service widget each returned 200 and executed the fixture, producing SYSV_SERVICE_PERM_BYPASS. UID-0 and UID-1001 runs produced their respective OS identities.

[Captured requests and results](evidence.txt).

## Impact

A user denied terminal and service-management permissions can execute a chosen program under their worker UID, including root for a UID-0 worker.
