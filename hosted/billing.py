import hashlib
import hmac
import json
import os
import time

import httpx
from fastapi import HTTPException

from .store import database


def configured():
    return all(os.getenv(key) for key in ('STRIPE_SECRET_KEY', 'STRIPE_PRICE_ID', 'STRIPE_WEBHOOK_SECRET'))


async def stripe(method, path, data=None, key=None):
    headers = {'Authorization': 'Bearer ' + os.environ['STRIPE_SECRET_KEY']}
    if key:
        headers['Idempotency-Key'] = key
    async with httpx.AsyncClient(timeout=15) as client:
        try:
            reply = await client.request(method, 'https://api.stripe.com/v1/' + path, headers=headers,
                                         data=data if method == 'POST' else None,
                                         params=data if method == 'GET' else None)
            reply.raise_for_status()
        except httpx.HTTPError:
            raise HTTPException(502, 'Billing provider unavailable.')
        return reply.json()


async def billing_link(row, portal, origin):
    if not configured():
        raise HTTPException(503, 'Billing is not configured.')
    customer = row['customer']
    if not customer:
        if portal:
            raise HTTPException(409, 'No billing account yet.')
        customer = (await stripe('POST', 'customers', {'metadata[workspace]': row['id']},
                                 'workspace-' + row['id']))['id']
        with database() as db:
            db.execute('UPDATE workspace SET customer=? WHERE id=?', (customer, row['id']))
    if not portal and not row['paid']:
        # Avoid a second subscription while the checkout webhook is in flight.
        active = await stripe('GET', 'subscriptions', {'customer': customer, 'price': os.environ['STRIPE_PRICE_ID'],
                                                       'status': 'active', 'limit': '1'})
        if active['data']:
            portal = True
        else:
            pending = await stripe('GET', 'checkout/sessions', {'customer': customer, 'status': 'open', 'limit': '10'})
            for session in pending['data']:
                if session.get('mode') == 'subscription' and session.get('url'):
                    return session['url']
    if portal or row['paid']:
        return (await stripe('POST', 'billing_portal/sessions', {'customer': customer, 'return_url': origin}))['url']
    data = {'customer': customer, 'mode': 'subscription', 'line_items[0][price]': os.environ['STRIPE_PRICE_ID'],
            'line_items[0][quantity]': '1', 'success_url': origin + '/?billing=return', 'cancel_url': origin}
    return (await stripe('POST', 'checkout/sessions', data,
                         f"checkout-{row['id']}-{int(time.time()) // 1800}"))['url']


async def webhook(body, signature):
    if not configured():
        raise HTTPException(503, 'Billing is not configured.')
    try:
        parts = [item.split('=', 1) for item in signature.split(',')]
        timestamp = next(v for k, v in parts if k == 't')
        expected = hmac.new(os.environ['STRIPE_WEBHOOK_SECRET'].encode(), timestamp.encode() + b'.' + body,
                            hashlib.sha256).hexdigest()
        if abs(time.time() - int(timestamp)) > 300 or not any(
                k == 'v1' and hmac.compare_digest(v, expected) for k, v in parts):
            raise ValueError()
        event = json.loads(body)
        obj = event['data']['object']
    except (ValueError, KeyError, StopIteration, TypeError):
        raise HTTPException(400, 'Invalid billing event.')
    if event['type'] not in ('customer.subscription.created', 'customer.subscription.updated',
                             'customer.subscription.deleted', 'checkout.session.completed'):
        return
    customer = obj.get('customer')
    with database() as db:
        if not db.execute('SELECT 1 FROM workspace WHERE customer=?', (customer,)).fetchone():
            return
    subscriptions = await stripe('GET', 'subscriptions', {'customer': customer, 'price': os.environ['STRIPE_PRICE_ID'],
                                                          'status': 'active', 'limit': '1'})
    with database() as db:
        db.execute('UPDATE workspace SET paid=? WHERE customer=?', (bool(subscriptions['data']), customer))
