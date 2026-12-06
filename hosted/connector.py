"""Outbound connector for one dedicated OpsHub runtime."""
import asyncio
import base64
import json
import os
from pathlib import Path
from urllib.parse import urlsplit

import httpx
from websockets.asyncio.client import connect

from .protocol import MAX_BODY, MAX_FRAME, permitted

URL_KEYS = ('ollama_host', 'prometheus_url', 'alertmanager_url', 'jenkins_url', 'docker_host', 'langfuse_base_url')


def bind(directory, workspace):
    # Persist across process restarts and token rotations. Never silently rebind a runtime.
    path = Path(directory) / 'workspace'
    try:
        with path.open('x') as handle:
            handle.write(workspace)
    except FileExistsError:
        if path.read_text() != workspace:
            raise RuntimeError('This runtime belongs to another workspace.')


def approved_settings(path, body, destinations):
    if path not in ('/api/mcp/settings/', '/api/mcp/settings/test/') or not body:
        return True
    values = json.loads(body)
    if not isinstance(values, dict):
        return False
    for key in URL_KEYS:
        if values.get(key) and values[key].rstrip('/') not in destinations.get(key, []):
            return False
    if 'chroma_host' in values or 'chroma_port' in values:
        pair = [str(values.get('chroma_host', '')), str(values.get('chroma_port', ''))]
        if pair not in destinations.get('chroma', []):
            return False
    return True


async def forward(packet, client, destinations):
    packet_id = packet['id']
    try:
        body = base64.b64decode(packet['body'], validate=True)
        method, target = packet['method'], packet['target']
        if not permitted(method, target, body) or not approved_settings(urlsplit(target).path, body, destinations):
            return {'id': packet_id, 'status': 403, 'body': base64.b64encode(
                b'{"detail":"Operation or service address is not approved on this connector."}').decode()}
        headers = {'content-type': packet['type']} if packet.get('type') else {}
        async with client.stream(method, target, content=body, headers=headers) as response:
            if response.headers.get('X-OpsHub-Workspace') != client.headers['X-OpsHub-Workspace']:
                raise ValueError('Runtime binding mismatch')
            data = bytearray()
            async for chunk in response.aiter_bytes():
                if len(data) + len(chunk) > MAX_BODY:
                    raise ValueError('Oversized response')
                data.extend(chunk)
            if data:
                json.loads(data)
            return {'id': packet_id, 'status': response.status_code, 'body': base64.b64encode(data).decode()}
    except (httpx.HTTPError, ValueError, TypeError, KeyError, AttributeError):
        return {'id': packet_id, 'status': 502, 'body': base64.b64encode(b'{"detail":"Runtime unavailable."}').decode()}


async def main():
    url = os.environ['OPSHUB_RELAY_URL']
    address = urlsplit(url)
    if address.scheme != 'wss' and not (address.scheme == 'ws' and address.hostname in ('localhost', '127.0.0.1')):
        raise RuntimeError('Use a wss:// relay.')
    local = os.getenv('OPSHUB_RUNTIME_ORIGIN', 'http://127.0.0.1:8000').rstrip('/')
    headers = {'Authorization': 'Bearer ' + os.environ['OPSHUB_CONNECTOR_TOKEN']}
    upstream = {'X-API-Key': os.environ['OPSHUB_API_KEY'], 'X-OpsHub-Workspace': os.environ['OPSHUB_WORKSPACE_ID']}
    if os.getenv('OPSHUB_OPERATOR_TOKEN'):
        upstream['Authorization'] = 'Token ' + os.environ['OPSHUB_OPERATOR_TOKEN']
    destinations = json.loads(os.getenv('OPSHUB_ALLOWED_ENDPOINTS', '{}'))
    async with httpx.AsyncClient(base_url=local, headers=upstream, timeout=105, trust_env=False) as client:
        probe = await client.get('/api/health/')
        probe.raise_for_status()
        if probe.headers.get('X-OpsHub-Workspace') != os.environ['OPSHUB_WORKSPACE_ID']:
            raise RuntimeError('Dedicated OpsHub runtime did not confirm its workspace binding.')
        async for socket in connect(url, additional_headers=headers, max_size=MAX_FRAME, compression=None):
            from websockets.exceptions import ConnectionClosed
            tasks = set()
            try:
                hello = json.loads(await socket.recv())
                workspace = hello['workspace']
                if workspace != os.environ['OPSHUB_WORKSPACE_ID']:
                    raise RuntimeError('Pairing identity mismatch.')
                bind(os.environ['OPSHUB_BINDING_DIR'], workspace)

                async def respond(packet):
                    result = await forward(packet, client, destinations)
                    try:
                        await socket.send(json.dumps(result))
                    except ConnectionClosed:
                        pass

                async for message in socket:
                    if len(tasks) >= 12:
                        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
                    task = asyncio.create_task(respond(json.loads(message)))
                    tasks.add(task)
                    task.add_done_callback(tasks.discard)
            except ConnectionClosed:
                pass
            finally:
                for job in tuple(tasks):
                    job.cancel()
                await asyncio.gather(*tasks, return_exceptions=True)
            await asyncio.sleep(2)


if __name__ == '__main__':
    asyncio.run(main())
