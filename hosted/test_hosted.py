import asyncio
import base64
import concurrent.futures
import hashlib
import hmac
import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

import httpx
from fastapi.testclient import TestClient

from .app import app
from .connector import approved_settings, bind, forward
from .store import database, month, new_session, reserve


class WorkspaceTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        env = patch.dict(os.environ, {'OPSHUB_PUBLIC_ORIGIN': 'https://ops.example',
                                      'OPSHUB_ACCOUNT_DB': str(Path(temp.name) / 'accounts.db'),
                                      'GITHUB_CLIENT_ID': 'client', 'GITHUB_CLIENT_SECRET': 'unused'})
        env.start()
        self.addCleanup(env.stop)
        self.client = self.enterContext(TestClient(app, base_url='https://ops.example'))
        self.pool = self.enterContext(concurrent.futures.ThreadPoolExecutor(max_workers=6))
        self.a, self.b = new_session(1, 'alice'), new_session(2, 'bob')

    def headers(self, value):
        return {'cookie': 'ops_session=' + value, 'origin': 'https://ops.example'}

    def pair(self, user):
        return self.client.post('/account/connector/issue', headers=self.headers(user)).json()['token']

    def socket(self, token):
        return self.client.websocket_connect('/account/connect', headers={'authorization': 'Bearer ' + token})

    def test_login_state_and_revocable_sessions(self):
        self.assertEqual(self.client.get('/account/me').status_code, 401)
        login = self.client.get('/account/login', follow_redirects=False)
        self.assertIn('code_challenge_method=S256', login.headers['location'])
        callback = self.client.get('/account/callback?code=x&state=wrong')
        self.assertEqual(callback.status_code, 400)
        headers = self.headers(self.a)
        self.assertEqual(self.client.post('/account/logout', headers={**headers, 'origin': 'https://elsewhere.invalid'}).status_code, 403)
        self.assertEqual(self.client.post('/account/logout', headers=headers).status_code, 200)
        self.assertEqual(self.client.get('/account/me', headers=headers).status_code, 401)

    def test_oauth_callback_creates_workspace_and_rejects_replay(self):
        login = self.client.get('/account/login', follow_redirects=False)
        state = login.cookies['ops_state']
        remote = AsyncMock()
        remote.post.return_value = httpx.Response(200, json={'access_token': 'short-lived'},
                                                  request=httpx.Request('POST', 'https://github.com'))
        remote.get.return_value = httpx.Response(200, json={'id': 123, 'login': 'new-engineer'},
                                                 request=httpx.Request('GET', 'https://api.github.com/user'))
        with patch('hosted.app.httpx.AsyncClient') as mock:
            mock.return_value.__aenter__.return_value = remote
            response = self.client.get('/account/callback', params={'state': state, 'code': 'example'},
                                       follow_redirects=False)
        self.assertEqual(response.status_code, 303)
        self.assertEqual(self.client.get('/account/me').json()['name'], 'new-engineer')
        replay = self.client.get('/account/callback', params={'state': state, 'code': 'example'},
                                 headers={'cookie': 'ops_state=' + state})
        self.assertEqual(replay.status_code, 400)

    def test_real_relay_isolates_matching_incident_ids_and_history(self):
        with self.socket(self.pair(self.a)) as alice, self.socket(self.pair(self.b)) as bob:
            self.assertNotEqual(alice.receive_json()['workspace'], bob.receive_json()['workspace'])
            for name, token, socket in [('alice', self.a, alice), ('bob', self.b, bob)]:
                call = self.pool.submit(self.client.post, '/api/mcp/chat/', json={'incident_id': 7, 'message': 'Why?'},
                                        headers=self.headers(token))
                packet = socket.receive_json()
                self.assertEqual(json.loads(base64.b64decode(packet['body']))['incident_id'], 7)
                payload = json.dumps({'engine_status': 'ok', 'reply': name + ' evidence'}).encode()
                socket.send_json({'id': packet['id'], 'status': 200, 'body': base64.b64encode(payload).decode()})
                self.assertEqual(call.result(timeout=5).json()['reply'], name + ' evidence')
            for name, user in [('alice', self.a), ('bob', self.b)]:
                self.assertEqual(self.client.get('/account/me', headers=self.headers(user)).json()['used'], 1)
                history = self.client.get('/account/reports', headers=self.headers(user)).json()
                self.assertEqual([x['body'] for x in history], [name + ' evidence'])

    def test_rotation_disconnect_and_refund(self):
        first = self.pair(self.a)
        with self.socket(first) as socket:
            socket.receive_json()
            pending = self.pool.submit(self.client.post, '/api/mcp/chat/', json={'incident_id': 1, 'message': 'Why?'},
                                       headers=self.headers(self.a))
            socket.receive_json()
            self.pair(self.a)
            self.assertEqual(pending.result(timeout=5).status_code, 502)
        self.assertEqual(self.client.get('/account/me', headers=self.headers(self.a)).json()['used'], 0)
        from starlette.websockets import WebSocketDisconnect
        with self.assertRaises(WebSocketDisconnect):
            with self.socket(first):
                self.fail('Revoked token was accepted')

    def test_expired_quota_and_disabled_operations(self):
        headers = self.headers(self.a)
        for path, body in [('mcp/tools/1/run/', {}), ('mcp/chat/', {'message': 'unscoped'}),
                           ('mcp/chat/', {'incident_id': 1, 'remediate': True})]:
            self.assertEqual(self.client.post('/api/' + path, json=body, headers=headers).status_code, 403)
        ws = self.client.get('/account/me', headers=headers).json()['id']
        with patch.dict(os.environ, {'OPSHUB_TRIAL_LIMIT': '2'}):
            self.assertEqual(sum(self.pool.map(lambda _: reserve(ws, month()), range(8))), 2)
        with database() as db:
            db.execute('UPDATE workspace SET created=0 WHERE id=?', (ws,))
        self.assertEqual(self.client.get('/api/incidents/', headers=headers).status_code, 402)
        self.assertEqual(self.client.get('/account/reports', headers=headers).status_code, 200)

    def test_stripe_signature_and_authoritative_plan(self):
        with patch.dict(os.environ, {'STRIPE_SECRET_KEY': 'x', 'STRIPE_WEBHOOK_SECRET': 'secret', 'STRIPE_PRICE_ID': 'p'}):
            with database() as db:
                db.execute("UPDATE workspace SET customer='cus_1' WHERE github_id='1'")
            body = json.dumps({'type': 'customer.subscription.updated', 'data': {'object': {'customer': 'cus_1'}}}).encode()
            now = str(int(time.time()))
            sig = hmac.new(b'secret', now.encode() + b'.' + body, hashlib.sha256).hexdigest()
            self.assertEqual(self.client.post('/account/webhook', content=body).status_code, 400)
            with patch('hosted.billing.stripe', new=AsyncMock(return_value={'data': [{'id': 'sub'}]})):
                for _ in range(2):
                    self.assertEqual(self.client.post('/account/webhook', content=body,
                                                      headers={'stripe-signature': f't={now},v1={sig}'}).status_code, 200)
            self.assertEqual(self.client.get('/account/me', headers=self.headers(self.a)).json()['plan'], 'subscribed')
            self.assertEqual(self.client.get('/account/me', headers=self.headers(self.b)).json()['plan'], 'trial')

    def test_connector_routes_only_to_fixed_runtime_and_approved_endpoints(self):
        with tempfile.TemporaryDirectory() as folder:
            bind(folder, 'alice')
            bind(folder, 'alice')
            with self.assertRaises(RuntimeError):
                bind(folder, 'bob')
        self.assertFalse(approved_settings('/api/mcp/settings/', b'{"jenkins_url":"http://other"}', {}))

        async def scenario():
            def respond(req):
                self.assertEqual(str(req.url), 'http://worker/api/incidents/7/')
                return httpx.Response(200, json={'id': 7}, headers={'X-OpsHub-Workspace': 'alice'})
            async with httpx.AsyncClient(base_url='http://worker', headers={'X-OpsHub-Workspace': 'alice'}, transport=httpx.MockTransport(respond)) as client:
                packet = {'id': 'one', 'method': 'GET', 'target': '/api/incidents/7/', 'body': ''}
                result = await forward(packet, client, {})
                self.assertEqual(json.loads(base64.b64decode(result['body'])), {'id': 7})
                result = await forward({**packet, 'target': 'https://other/api/incidents/7/'}, client, {})
                self.assertEqual(result['status'], 403)
        asyncio.run(scenario())
