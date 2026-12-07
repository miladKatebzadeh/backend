import asyncio
import base64
import hashlib
import json
import os
import secrets
import time
from contextlib import asynccontextmanager
from urllib.parse import urlencode, urlsplit

import httpx
from fastapi import FastAPI, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import JSONResponse, RedirectResponse, Response

from . import billing
from .protocol import MAX_BODY, permitted
from .relay import Connection
from .store import DAY, database, digest, initialize, month, new_session, plan, release, reserve


def origin():
    return os.environ['OPSHUB_PUBLIC_ORIGIN'].rstrip('/')


@asynccontextmanager
async def lifespan(app):
    public = urlsplit(origin())
    if (public.scheme != 'https' and not (public.scheme == 'http' and public.hostname in ('localhost', '127.0.0.1'))) or public.path:
        raise RuntimeError('Set OPSHUB_PUBLIC_ORIGIN to the public HTTPS origin (localhost supported).')
    initialize()
    yield


app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
connections = {}


@app.middleware('http')
async def browser_boundary(request, next_handler):
    if (request.method not in ('GET', 'HEAD') and request.url.path != '/account/webhook'
            and request.headers.get('origin') != origin()):
        return JSONResponse({'detail': 'Untrusted origin.'}, status_code=403)
    response = await next_handler(request)
    response.headers['Cache-Control'] = 'no-store'
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['Referrer-Policy'] = 'no-referrer'
    return response


def workspace(request):
    with database() as db:
        row = db.execute('SELECT w.* FROM workspace w JOIN session s ON s.workspace=w.id '
                         'WHERE s.hash=? AND s.expires>?', (digest(request.cookies.get('ops_session', '')),
                                                            int(time.time()))).fetchone()
    if not row:
        raise HTTPException(401, 'Sign in to your workspace.')
    return row


def cookie(response, name, value, lifetime):
    response.set_cookie(name, value, max_age=lifetime, httponly=True, samesite='lax',
                        secure=origin().startswith('https://'), path='/')


@app.get('/account/login')
def login():
    if not os.getenv('GITHUB_CLIENT_ID') or not os.getenv('GITHUB_CLIENT_SECRET'):
        raise HTTPException(503, 'Sign-in has not been configured.')
    state, verifier = secrets.token_urlsafe(32), secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip('=')
    now = int(time.time())
    with database() as db:
        db.execute('DELETE FROM oauth WHERE expires<=?', (now,))
        db.execute('INSERT INTO oauth VALUES(?,?,?)', (digest(state), verifier, now + 600))
    query = urlencode({'client_id': os.environ['GITHUB_CLIENT_ID'], 'state': state,
                       'redirect_uri': origin() + '/account/callback', 'code_challenge': challenge,
                       'code_challenge_method': 'S256', 'scope': 'read:user'})
    response = RedirectResponse('https://github.com/login/oauth/authorize?' + query)
    cookie(response, 'ops_state', state, 600)
    return response


@app.get('/account/callback')
async def callback(request: Request, state: str = '', code: str = ''):
    if not state or not code or not secrets.compare_digest(state.encode(), request.cookies.get('ops_state', '').encode()):
        raise HTTPException(400, 'Sign-in expired. Start again.')
    with database() as db:
        db.execute('BEGIN IMMEDIATE')
        flow = db.execute('SELECT verifier FROM oauth WHERE state=? AND expires>?', (digest(state), time.time())).fetchone()
        db.execute('DELETE FROM oauth WHERE state=?', (digest(state),))
    if not flow:
        raise HTTPException(400, 'Sign-in expired. Start again.')
    async with httpx.AsyncClient(timeout=15) as client:
        try:
            token = await client.post('https://github.com/login/oauth/access_token', headers={'Accept': 'application/json'},
                                      data={'client_id': os.environ['GITHUB_CLIENT_ID'],
                                            'client_secret': os.environ['GITHUB_CLIENT_SECRET'], 'code': code,
                                            'code_verifier': flow[0], 'redirect_uri': origin() + '/account/callback'})
            token.raise_for_status()
            identity = await client.get('https://api.github.com/user', headers={
                'Authorization': 'Bearer ' + token.json()['access_token'], 'Accept': 'application/vnd.github+json'})
            identity.raise_for_status()
            user = identity.json()
            session = new_session(user['id'], user['login'])
        except (httpx.HTTPError, ValueError, KeyError):
            raise HTTPException(401, 'GitHub sign-in did not complete.')
    response = RedirectResponse(origin(), status_code=303)
    response.delete_cookie('ops_state')
    cookie(response, 'ops_session', session, 7 * DAY)
    return response


@app.post('/account/logout')
def logout(request: Request):
    with database() as db:
        db.execute('DELETE FROM session WHERE hash=?', (digest(request.cookies.get('ops_session', '')),))
    response = JSONResponse({'ok': True})
    response.delete_cookie('ops_session')
    return response


@app.get('/account/me')
def me(request: Request):
    row = workspace(request)
    status, limit = plan(row)
    with database() as db:
        used = db.execute('SELECT amount FROM usage WHERE workspace=? AND month=?', (row['id'], month())).fetchone()
    return {'id': row['id'], 'name': row['username'], 'connected': row['id'] in connections,
            'paired': bool(row['agent_hash']), 'plan': status, 'used': used[0] if used else 0, 'limit': limit,
            'trial_ends': row['created'] + int(os.getenv('OPSHUB_TRIAL_DAYS', '14')) * DAY,
            'billing': billing.configured(), 'customer': bool(row['customer'])}


@app.post('/account/connector/{action}')
async def pairing(action: str, request: Request):
    row = workspace(request)
    if action not in ('issue', 'revoke'):
        raise HTTPException(404)
    token = secrets.token_urlsafe(40) if action == 'issue' else ''
    with database() as db:
        db.execute('UPDATE workspace SET agent_hash=? WHERE id=?', (digest(token) if token else None, row['id']))
    previous = connections.pop(row['id'], None)
    if previous:
        previous.disconnect()
        await previous.socket.close(code=1008)
    return {'token': token, 'workspace': row['id']}


@app.websocket('/account/connect')
async def connect(socket: WebSocket):
    auth = socket.headers.get('authorization', '')
    if not auth.startswith('Bearer ') or socket.headers.get('origin'):
        await socket.close(code=1008)
        return
    with database() as db:
        row = db.execute('SELECT id FROM workspace WHERE agent_hash=?', (digest(auth[7:]),)).fetchone()
    if not row or row['id'] in connections:
        await socket.close(code=1008)
        return
    key = row['id']
    conn = Connection(socket)
    connections[key] = conn
    try:
        await socket.accept()
        await socket.send_json({'workspace': key})
        while True:
            packet = await socket.receive_json()
            waiter = conn.pending.get(packet['id'])
            if waiter and not waiter.done():
                waiter.set_result(packet)
    except (WebSocketDisconnect, KeyError, ValueError, RuntimeError, TypeError):
        pass
    finally:
        if connections.get(key) is conn:
            connections.pop(key)
        conn.disconnect()


@app.get('/account/reports')
def reports(request: Request):
    row = workspace(request)
    with database() as db:
        cutoff = int(time.time()) - DAY * int(os.getenv('OPSHUB_REPORT_DAYS', '30'))
        db.execute('DELETE FROM report WHERE workspace=? AND created<?', (row['id'], cutoff))
        return [dict(r) for r in db.execute('SELECT id,incident,created,body FROM report WHERE workspace=? '
                                            'ORDER BY id DESC LIMIT 100', (row['id'],))]


@app.post('/account/billing/{action}')
async def payment(action: str, request: Request):
    if action not in ('checkout', 'portal'):
        raise HTTPException(404)
    return {'url': await billing.billing_link(workspace(request), action == 'portal', origin())}


async def read_limited(request, limit):
    buf = bytearray()
    async for chunk in request.stream():
        if len(buf) + len(chunk) > limit:
            raise HTTPException(413, 'Request too large.')
        buf.extend(chunk)
    return bytes(buf)


@app.post('/account/webhook')
async def webhook(request: Request):
    await billing.webhook(await read_limited(request, 200000), request.headers.get('stripe-signature', ''))
    return {'ok': True}


@app.api_route('/api/{path:path}', methods=['GET', 'POST', 'PATCH', 'DELETE'])
async def gateway(path: str, request: Request):
    row = workspace(request)
    key = row['id']
    target = '/api/' + path + ('?' + request.url.query if request.url.query else '')
    body = await read_limited(request, MAX_BODY)
    if not permitted(request.method, target, body):
        raise HTTPException(403, 'This operation is unavailable in the hosted workspace.')
    if plan(row)[0] == 'expired':
        raise HTTPException(402, 'Workspace trial ended.')
    conn = connections.get(key)
    if conn is None:
        raise HTTPException(503, 'Your workspace connector is offline.')
    analysis = path == 'mcp/chat/'
    period = month()
    if analysis and not reserve(key, period):
        raise HTTPException(429, 'Monthly analysis allowance reached.')
    completed = False
    try:
        status, payload = await conn.call(request.method, target, body, request.headers.get('content-type', ''))
        if analysis and 200 <= status < 300:
            result = json.loads(payload)
            if result.get('engine_status') == 'ok':
                with database() as db:
                    db.execute('INSERT INTO report(workspace,incident,created,body) VALUES(?,?,?,?)',
                               (key, json.loads(body)['incident_id'], int(time.time()), str(result.get('reply', ''))[:16000]))
                completed = True
        return Response(payload, status_code=status, media_type='application/json')
    finally:
        if analysis and not completed:
            release(key, period)


@app.get('/account/health')
def health():
    with database() as db:
        db.execute('SELECT 1 FROM workspace LIMIT 1')
    return {'status': 'ok'}


@app.delete('/account/reports')
def clear_reports(request: Request):
    row = workspace(request)
    with database() as db:
        db.execute('DELETE FROM report WHERE workspace=?', (row['id'],))
    return {'ok': True}
