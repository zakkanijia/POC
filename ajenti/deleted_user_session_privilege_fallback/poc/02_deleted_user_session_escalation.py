#!/usr/bin/env python3
"""Deleted-account session probe.

A permission-restricted users-provider session (uid 0, all permissions false)
survives deletion of its account. UsersAuthenticationProvider.authorize() then
falls back to each permission's default value for the now-missing username, so
most permissions become true while the already-running worker keeps its uid 0.
The probe proves the denied terminal endpoint becomes usable after deletion and
executes a command as root. Original config/users state is restored.
"""
import json
import os
import sys
import time

import requests

BASE = os.environ.get('AJENTI_BASE', 'http://127.0.0.1:24142')
ROOT_USER = os.environ.get('AJENTI_ROOT_USER', 'root')
ROOT_PASS = os.environ.get('AJENTI_ROOT_PASS', 'AjentiRootPass!2026')
ADMIN = 'ajentiadmin'
ADMIN_PASS = 'AjentiAdminPass!2026'
RESTRICTED = os.environ.get('AJENTI_TEST_USER', 'ajentirestricted')
TEST_UID = int(os.environ.get('AJENTI_TEST_UID', '0'))
RESTRICTED_PASS = 'AjentiRestrictedPass!2026'

def sess():
    s = requests.Session()
    s.trust_env = False
    return s

def show(label, r, limit=1200):
    print(f'--- {label}: HTTP {r.status_code}')
    print('headers:', {k: v for k, v in r.headers.items() if k.lower() in
                        ('set-cookie', 'x-auth-identity', 'content-type', 'x-worker-name')})
    print('body:', r.text[:limit])
    return r

def main():
    root = sess()
    r = root.post(BASE + '/api/core/auth', json={'mode': 'normal', 'username': ROOT_USER, 'password': ROOT_PASS})
    show('root login', r)
    if r.json().get('success') is not True:
        return 2
    cfg = root.get(BASE + '/api/core/config').json()
    original_users = root.get(BASE + '/api/auth-users/config').json()
    permissions = root.get(BASE + '/api/core/permissions').json()
    denied_perms = {p['id']: False for p in permissions}
    print('restricted permissions: all', len(denied_perms), 'false')

    try:
        users_payload = {'users': {
            ADMIN: {'email': 'admin@lab.local', 'uid': 0, 'permissions': {}},
            RESTRICTED: {'email': 'restricted@lab.local', 'uid': TEST_UID, 'permissions': denied_perms},
        }}
        show('create admin + restricted users', root.post(BASE + '/api/auth-users/config', json=users_payload), 300)
        show('set admin password', root.post(BASE + '/api/auth-users/password/' + ADMIN,
                                            data=ADMIN_PASS.encode()), 150)
        show('set restricted password', root.post(BASE + '/api/auth-users/password/' + RESTRICTED,
                                                 data=RESTRICTED_PASS.encode()), 150)
        new_auth = dict(cfg['auth'])
        new_auth['provider'] = 'users'
        show('switch provider to users', root.post(BASE + '/api/core/config', json={'auth': new_auth}), 250)
        time.sleep(1)

        user = sess()
        show('restricted login', user.post(BASE + '/api/core/auth',
              json={'mode': 'normal', 'username': RESTRICTED, 'password': RESTRICTED_PASS}))
        show('restricted identity before deletion', user.get(BASE + '/api/core/identity'), 400)
        show('terminal denied before deletion', user.post(BASE + '/api/terminal/script',
              json={'script': 'id; echo BEFORE_DELETE'}))

        data = root.get(BASE + '/api/auth-users/config').json()
        print('users before deletion:', sorted((data.get('users') or {}).keys()))
        deleted = (data.get('users') or {}).pop(RESTRICTED, None)
        print('deleted entry name:', RESTRICTED, 'present:', deleted is not None)
        show('admin deletes restricted account', root.post(BASE + '/api/auth-users/config', json=data), 400)
        time.sleep(1.5)

        show('restricted session identity after deletion', user.get(BASE + '/api/core/identity'), 400)
        r = user.post(BASE + '/api/terminal/script',
                      json={'script': 'id; hostname; echo DELETED_USER_SESSION_ESCALATION'})
        show('terminal after deletion (old session)', r, 1500)
        print('SCRIPT OUTPUT AFTER DELETION:', r.text[:1000])
        show('terminal/create after deletion (old session)', user.post(BASE + '/api/terminal/create',
              json={'command': 'id > /tmp/aj_deleted_user_root.txt; sleep 2'}), 400)
        show('new login as deleted user (must fail)', sess().post(BASE + '/api/core/auth',
              json={'mode': 'normal', 'username': RESTRICTED, 'password': RESTRICTED_PASS}))
    except Exception as e:
        print('EXCEPTION:', repr(e))
        return 4
    finally:
        try:
            show('restore users.yml', root.post(BASE + '/api/auth-users/config', json=original_users), 200)
        except Exception as e:
            print('restore users error', repr(e))
        try:
            show('restore provider', root.post(BASE + '/api/core/config', json={'auth': cfg['auth']}), 200)
        except Exception as e:
            print('restore provider error', repr(e))
    return 0

if __name__ == '__main__':
    sys.exit(main())

