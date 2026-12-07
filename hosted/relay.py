import asyncio
import base64
import secrets

from fastapi import HTTPException, WebSocket

from .protocol import MAX_BODY


class Connection:
    def __init__(self, socket: WebSocket):
        self.socket = socket
        self.pending = {}
        self.send_lock = asyncio.Lock()

    async def call(self, method, target, body, content_type):
        if len(self.pending) >= 12:
            raise HTTPException(429, 'Workspace connector is busy.')
        request_id = secrets.token_hex(16)
        waiter = asyncio.get_running_loop().create_future()
        self.pending[request_id] = waiter
        try:
            async with self.send_lock:
                await self.socket.send_json({'id': request_id, 'method': method, 'target': target,
                                             'body': base64.b64encode(body).decode(), 'type': content_type})
            packet = await asyncio.wait_for(waiter, timeout=120)
            payload = base64.b64decode(packet['body'], validate=True)
            if len(payload) > MAX_BODY or not 200 <= int(packet['status']) <= 599:
                raise ValueError('Invalid response')
            return int(packet['status']), payload
        except asyncio.TimeoutError:
            raise HTTPException(504, 'Workspace runtime timed out.')
        except (OSError, RuntimeError, KeyError, ValueError):
            raise HTTPException(502, 'Workspace runtime disconnected or returned an invalid response.')
        finally:
            self.pending.pop(request_id, None)

    def disconnect(self):
        for waiter in self.pending.values():
            if not waiter.done():
                waiter.set_exception(ConnectionError('Disconnected'))
