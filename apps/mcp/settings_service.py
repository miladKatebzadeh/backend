"""Shared settings validation, persistence and connection probes."""
import ipaddress
import os
import re
import time
import uuid
from urllib.parse import urlparse

import requests
from django.db import transaction
from django.utils import timezone
from rest_framework import response

from apps.audit.models import AuditEvent
from apps.mcp.diagnostics import reset_langfuse
from apps.mcp.models import SystemSetting, get_setting, set_setting

PUBLIC_SETTINGS = (
    'ollama_host',
    'ollama_model',
    'prometheus_url',
    'alertmanager_url',
    'jenkins_url',
    'docker_host',
    'jenkins_user',
    'jenkins_token',
    'scrape_interval',
    'memory_min_mb',
    'disk_min_gb',
    'cpu_max_percent',
    'tool_timeout',
    'chroma_host',
    'chroma_port',
    'embedding_engine',
    'auto_remediate',
    'langfuse_base_url',
    'langfuse_public_key',
    'langfuse_secret_key',
)
SECRET_SETTINGS = {'jenkins_token', 'langfuse_secret_key'}
URL_SETTINGS = {'ollama_host', 'prometheus_url', 'alertmanager_url', 'jenkins_url', 'docker_host', 'langfuse_base_url'}
CLEARABLE_SETTINGS = {'jenkins_user', 'docker_host', 'alertmanager_url'}
INTEGER_SETTINGS = {
    'memory_min_mb': (64, 1_048_576),
    'disk_min_gb': (1, 100_000),
    'cpu_max_percent': (1, 100),
    'tool_timeout': (5, 180),
}
CONTROL_KEYS = {'confirm_reindex'}
BLOCKED_HOSTS = {'169.254.169.254', 'metadata.google.internal'}


def _defaults():
    return {
        'ollama_host': os.getenv('OLLAMA_HOST', 'http://localhost:11434'),
        'ollama_model': os.getenv('OLLAMA_MODEL', 'qwen2.5-coder:7b'),
        'prometheus_url': os.getenv('PROMETHEUS_URL', 'http://127.0.0.1:9090'),
        'alertmanager_url': os.getenv('ALERTMANAGER_URL', ''),
        'jenkins_url': os.getenv('JENKINS_URL', 'http://127.0.0.1:8080'),
        'docker_host': os.getenv('DOCKER_API_URL', ''),
        'jenkins_user': os.getenv('JENKINS_USER', ''),
        'jenkins_token': '',
        'scrape_interval': os.getenv('SCRAPE_INTERVAL', '15'),
        'memory_min_mb': '1024',
        'disk_min_gb': '5',
        'cpu_max_percent': '85',
        'tool_timeout': os.getenv('OPSHUB_TOOL_TIMEOUT', '60'),
        'chroma_host': os.getenv('CHROMA_HOST', 'localhost'),
        'chroma_port': os.getenv('CHROMA_PORT', '8001'),
        'embedding_engine': 'all-MiniLM-L6-v2',
        'auto_remediate': '0',
        'langfuse_base_url': os.getenv('LANGFUSE_BASE_URL') or os.getenv('LANGFUSE_HOST') or 'http://127.0.0.1:3030',
        'langfuse_public_key': os.getenv('LANGFUSE_PUBLIC_KEY', ''),
        'langfuse_secret_key': '',
    }


def _blocked_host(host):
    name = host.lower().rstrip('.')
    if name in BLOCKED_HOSTS:
        return True
    try:
        return ipaddress.ip_address(name) == ipaddress.ip_address('169.254.169.254')
    except ValueError:
        return False


def _normalize_http_url(key, value):
    parsed = urlparse(value)
    if parsed.scheme not in ('http', 'https') or not parsed.hostname:
        raise ValueError(f'{key} must be an http(s) URL')
    if parsed.username or parsed.password:
        raise ValueError(f'{key} must not include a username or password')
    if _blocked_host(parsed.hostname):
        raise ValueError(f'{key} points at a blocked metadata address')
    host = parsed.hostname.lower().rstrip('.')
    host_text = f'[{host}]' if ':' in host else host
    port = f':{parsed.port}' if parsed.port else ''
    path = parsed.path.rstrip('/')
    return f'{parsed.scheme}://{host_text}{port}{path}'


def _clean_setting(key, value):
    if key in URL_SETTINGS:
        normalized = _normalize_http_url(key, value)
        if key == 'langfuse_base_url':
            for suffix in ('/api/public/otel/v1/traces', '/api/public/otel', '/api/public/ingestion', '/api/public'):
                if normalized.endswith(suffix):
                    normalized = normalized[:-len(suffix)]
                    break
        return normalized
    if key == 'chroma_port':
        port = int(value)
        if not 1 <= port <= 65535:
            raise ValueError('chroma_port must be between 1 and 65535')
        return str(port)
    if key == 'scrape_interval':
        seconds = int(value)
        if not 5 <= seconds <= 3600:
            raise ValueError('scrape_interval must be between 5 and 3600 seconds')
        return str(seconds)
    if key in INTEGER_SETTINGS:
        low, high = INTEGER_SETTINGS[key]
        number = int(value)
        if not low <= number <= high:
            raise ValueError(f'{key} must be between {low} and {high}')
        return str(number)
    if key == 'auto_remediate':
        return '1' if value.lower() in ('1', 'true', 'yes', 'on') else '0'
    if key == 'chroma_host':
        if '://' in value or any(char.isspace() for char in value) or not value:
            raise ValueError('chroma_host must be a hostname or IP')
        if _blocked_host(value):
            raise ValueError('chroma_host points at a blocked metadata address')
        return value.lower().rstrip('.')
    if key == 'ollama_model' and not re.fullmatch(r'[\w.\-:]{1,120}', value):
        raise ValueError('ollama_model contains unsupported characters')
    if key == 'embedding_engine' and not re.fullmatch(r'[\w.\-:/]{1,200}', value):
        raise ValueError('embedding_engine contains unsupported characters')
    if key == 'jenkins_user' and any(char.isspace() for char in value):
        raise ValueError('jenkins_user cannot contain spaces')
    if key in ('langfuse_public_key', 'langfuse_secret_key'):
        if not 8 <= len(value) <= 300 or any(char.isspace() or ord(char) < 32 for char in value):
            raise ValueError(f'{key} contains unsupported characters')
        return value
    return value


def _stored_settings():
    defaults = _defaults()
    stored = {row.key: row.value for row in SystemSetting.objects.all()}
    payload = {}
    for key, default in defaults.items():
        if key in stored:
            payload[key] = stored[key]
        else:
            payload[key] = default
    payload['jenkins_token'] = ''
    payload['jenkins_token_set'] = bool(get_setting('jenkins_token', os.getenv('JENKINS_TOKEN', '')))
    payload['langfuse_secret_key'] = ''
    payload['langfuse_secret_set'] = bool(get_setting('langfuse_secret_key', os.getenv('LANGFUSE_SECRET_KEY', '')))
    return payload


def _confirmed(value):
    return str(value).lower() in ('1', 'true', 'yes', 'on')


def save_settings(data, *, actor='system', validator=None, allow_reindex=True):
    if not data:
        return response.Response({'detail': 'No configuration payload provided.'}, status=400)
    cleaned = {}
    errors = {}
    for key, raw_value in data.items():
        if key in CONTROL_KEYS:
            continue
        if key not in PUBLIC_SETTINGS:
            errors[key] = 'unknown setting'
            continue
        value = str(raw_value).strip()
        if value == '':
            if key in ('jenkins_token', 'langfuse_secret_key'):
                continue
            if key in CLEARABLE_SETTINGS:
                cleaned[key] = ''
                continue
            errors[key] = 'This field cannot be empty.'
            continue
        try:
            cleaned[key] = _clean_setting(key, value)
        except ValueError as exc:
            errors[key] = str(exc)
    if errors:
        return response.Response({'detail': 'Invalid settings.', 'errors': errors}, status=400)
    if not cleaned:
        return response.Response({'status': 'success', 'saved': [], 'notes': []})

    if validator is not None:
        errors = validator(cleaned)
        if errors:
            return response.Response({'detail': 'Invalid settings.', 'errors': errors}, status=400)

    reindex = False
    if 'embedding_engine' in cleaned:
        current = get_setting('embedding_engine', _defaults()['embedding_engine'])
        if cleaned['embedding_engine'] != current:
            if not allow_reindex or not _confirmed(data.get('confirm_reindex', '')):
                return response.Response({
                    'detail': 'Changing the embedding model rebuilds the knowledge index.',
                    'code': 'reindex_required',
                    'errors': {'embedding_engine': 'Confirm reindex before saving a new embedding model.'},
                }, status=409)
            reindex = True

    audit_payload = {key: value for key, value in cleaned.items() if key not in SECRET_SETTINGS}
    if 'jenkins_token' in cleaned:
        audit_payload['jenkins_token'] = 'updated'
    if 'langfuse_secret_key' in cleaned:
        audit_payload['langfuse_secret_key'] = 'updated'
    with transaction.atomic():
        for key, value in cleaned.items():
            set_setting(key, value)
        AuditEvent.objects.create(
            actor=actor, action='update', resource_type='system_setting',
            resource_id=','.join(sorted(cleaned)), payload=audit_payload,
        )
    notes = []
    if 'scrape_interval' in cleaned:
        notes.append('scrape_interval applies on the next collector cycle')
    if any(key.startswith('langfuse_') for key in cleaned):
        reset_langfuse()
        notes.append('langfuse settings apply on the next diagnosis')
    body = {'status': 'success', 'saved': sorted(cleaned), 'notes': notes}
    if reindex:
        from apps.knowledge.chroma import rebuild_knowledge_index
        body['reindex'] = rebuild_knowledge_index()
    return response.Response(body)



def _check_response(probed):
    if 300 <= probed.status_code < 400:
        raise ValueError('Redirects are not accepted for connection tests.')
    probed.raise_for_status()


def _probe_value(data, key):
    if key in data:
        return str(data.get(key) or '').strip()
    defaults = _defaults()
    return get_setting(key, defaults.get(key, ''))


def _langfuse_target(data):
    url = _clean_setting('langfuse_base_url', _probe_value(data, 'langfuse_base_url'))
    public = _probe_value(data, 'langfuse_public_key') or os.getenv('LANGFUSE_PUBLIC_KEY', '')
    secret = str(data.get('langfuse_secret_key') or '').strip() if data.get('_saved_only') else (str(data.get('langfuse_secret_key') or '').strip() or get_setting('langfuse_secret_key', os.getenv('LANGFUSE_SECRET_KEY', '')))
    if not str(public).strip() or not str(secret).strip():
        raise ValueError('Langfuse public key and secret key are required.')
    return url, _clean_setting('langfuse_public_key', str(public).strip()), _clean_setting('langfuse_secret_key', str(secret).strip())


def _project_names(payload):
    rows = payload if isinstance(payload, list) else []
    if isinstance(payload, dict):
        rows = payload.get('data') or payload.get('projects') or []
    names = []
    if isinstance(rows, list):
        for item in rows:
            if isinstance(item, dict) and item.get('name'):
                names.append(str(item['name']))
    return names


def probe_settings(data):
    service = str(data.get('service') or '').strip()
    started = time.perf_counter()
    try:
        if service == 'ollama':
            host = _clean_setting('ollama_host', _probe_value(data, 'ollama_host'))
            probed = requests.get(f'{host}/api/tags', timeout=3, allow_redirects=False)
            _check_response(probed)
            models = []
            for item in probed.json().get('models') or []:
                name = item.get('name') or item.get('model')
                if name:
                    models.append(name)
            message = f'{len(models)} model(s)'
            extra = {'models': models}
        elif service == 'prometheus':
            url = _clean_setting('prometheus_url', _probe_value(data, 'prometheus_url'))
            probed = requests.get(f'{url}/-/ready', timeout=3, allow_redirects=False)
            _check_response(probed)
            message = 'ready'
            extra = {}
        elif service == 'jenkins':
            url = _clean_setting('jenkins_url', _probe_value(data, 'jenkins_url'))
            user = _probe_value(data, 'jenkins_user')
            token = str(data.get('jenkins_token') or '').strip() if data.get('_saved_only') else (str(data.get('jenkins_token') or '').strip() or get_setting('jenkins_token', os.getenv('JENKINS_TOKEN', '')))
            auth = (user, token) if user and token else None
            probed = requests.get(f'{url}/whoAmI/api/json', auth=auth, timeout=3, allow_redirects=False)
            _check_response(probed)
            message = probed.json().get('name') or 'reachable'
            extra = {}
        elif service == 'docker':
            raw = _probe_value(data, 'docker_host')
            if not str(raw).strip():
                raise ValueError('docker_host must be an http(s) URL')
            url = _clean_setting('docker_host', raw)
            probed = requests.get(f'{url}/version', timeout=3, allow_redirects=False)
            _check_response(probed)
            message = str((probed.json() or {}).get('Version') or 'reachable')
            extra = {}
        elif service == 'alertmanager':
            raw = _probe_value(data, 'alertmanager_url')
            if not str(raw).strip():
                raise ValueError('alertmanager_url must be an http(s) URL')
            url = _clean_setting('alertmanager_url', raw)
            probed = requests.get(f'{url}/api/v2/status', timeout=3, allow_redirects=False)
            _check_response(probed)
            message = 'ready'
            extra = {}
        elif service == 'chroma':
            host = _clean_setting('chroma_host', _probe_value(data, 'chroma_host'))
            port = _clean_setting('chroma_port', _probe_value(data, 'chroma_port'))
            probed = requests.get(f'http://{host}:{port}/api/v2/heartbeat', timeout=3, allow_redirects=False)
            if probed.status_code == 404:
                probed = requests.get(f'http://{host}:{port}/api/v1/heartbeat', timeout=3, allow_redirects=False)
            _check_response(probed)
            message = 'heartbeat'
            extra = {}
        elif service == 'langfuse':
            url, public, secret = _langfuse_target(data)
            probed = requests.get(f'{url}/api/public/projects', auth=(public, secret), timeout=4, allow_redirects=False)
            if probed.status_code in (401, 403):
                raise PermissionError('The keys were rejected.')
            _check_response(probed)
            names = _project_names(probed.json() if probed.content else [])
            message = names[0] if names else 'keys accepted'
            extra = {}
        elif service == 'langfuse_trace':
            url, public, secret = _langfuse_target(data)
            trace_id = str(uuid.uuid4())
            stamp = timezone.now().isoformat()
            event = {
                'id': str(uuid.uuid4()),
                'type': 'trace-create',
                'timestamp': stamp,
                'body': {
                    'id': trace_id,
                    'timestamp': stamp,
                    'name': 'revive-settings-test',
                    'input': {'source': 'settings'},
                    'output': {'ok': True},
                },
            }
            probed = requests.post(
                f'{url}/api/public/ingestion',
                json={'batch': [event]},
                auth=(public, secret),
                timeout=5,
                allow_redirects=False,
            )
            if probed.status_code in (401, 403):
                raise PermissionError('The keys were rejected.')
            _check_response(probed)
            payload = probed.json() if probed.content else {}
            errors = payload.get('errors') if isinstance(payload, dict) else None
            if errors:
                first = errors[0] if isinstance(errors, list) and errors else {}
                detail = str(first.get('message') or first.get('error') or '') if isinstance(first, dict) else ''
                raise ValueError(detail[:200] or 'Langfuse rejected the sample trace.')
            message = f'revive-settings-test {trace_id}'
            extra = {'trace_id': trace_id}
        else:
            return response.Response({'detail': 'Unknown service.', 'errors': {'service': 'unknown service'}}, status=400)
    except ValueError as exc:
        return response.Response({'status': 'invalid', 'latency_ms': 0, 'message': str(exc)})
    except PermissionError as exc:
        latency = int((time.perf_counter() - started) * 1000)
        return response.Response({'status': 'invalid', 'latency_ms': latency, 'message': str(exc)})
    except Exception as exc:
        latency = int((time.perf_counter() - started) * 1000)
        return response.Response({'status': 'offline', 'latency_ms': latency, 'message': exc.__class__.__name__})
    latency = int((time.perf_counter() - started) * 1000)
    return response.Response({'status': 'connected', 'latency_ms': latency, 'message': message, **extra})


