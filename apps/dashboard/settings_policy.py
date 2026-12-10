"""Local console settings policy. Deployment-owned allowlists are not editable in the UI."""
import ipaddress
import json
import os
from urllib.parse import urlsplit

from apps.mcp.settings_service import _clean_setting, _defaults
from apps.mcp.models import get_setting

ENDPOINT_KEYS = {'ollama_host', 'prometheus_url', 'alertmanager_url', 'jenkins_url',
    'docker_host', 'langfuse_base_url', 'chroma_host', 'chroma_port'}
SECRET_FIELDS = {'jenkins_token', 'langfuse_secret_key'}
SERVICE_KEYS = {'ollama': 'ollama_host', 'docker': 'docker_host', 'jenkins': 'jenkins_url',
    'prometheus': 'prometheus_url', 'alertmanager': 'alertmanager_url',
    'chroma': 'chroma_host', 'langfuse': 'langfuse_base_url'}


def current(key):
    return get_setting(key, _defaults().get(key, ''))


def _canonical(key, raw):
    value = str(raw).strip()
    if key == 'chroma_host':
        if any(c in value for c in '/@?#\\%:'):
            raise ValueError('Use a DNS hostname or IPv4 address for Chroma.')
        host = _clean_setting(key, value)
        if not host or not all(c.isascii() and (c.isalnum() or c in '.-') for c in host):
            raise ValueError('Invalid service hostname.')
    else:
        parsed = urlsplit(value)
        if parsed.query or parsed.fragment or any(c.isspace() or ord(c) < 32 for c in value) or '\\' in value or '%' in parsed.netloc:
            raise ValueError('Endpoint must not include query, fragment, encoded host or whitespace.')
        value = _clean_setting(key, value)
        host = urlsplit(value).hostname
    if not host or host.rstrip('.').lower() in {'metadata.google.internal', 'metadata', 'instance-data'}:
        raise ValueError('Blocked service destination.')
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None:
        ip = getattr(ip, 'ipv4_mapped', None) or ip
        if ip.is_link_local or ip.is_unspecified or ip.is_multicast or ip.is_reserved:
            raise ValueError('Blocked service destination.')
    return host if key == 'chroma_host' else value


def _allowed(key, value, port=None):
    try:
        configured = json.loads(os.getenv('OPSHUB_UI_ALLOWED_ENDPOINTS', '{}'))
        entries = configured.get(key, []) if isinstance(configured, dict) else []
        if not isinstance(entries, list):
            return False
        canonical = _canonical(key, value)
        if key == 'chroma_host':
            candidate = f"{canonical}:{_clean_setting('chroma_port', str(port))}"
            return candidate in entries
        return any(isinstance(entry, str) and _canonical(key, entry) == canonical for entry in entries)
    except (ValueError, TypeError, AttributeError):
        return False


def validate_changes(cleaned):
    errors = {}
    for key in ENDPOINT_KEYS.intersection(cleaned):
        value = cleaned[key]
        if key in ('docker_host', 'alertmanager_url') and not value:
            continue
        if key in ('chroma_host', 'chroma_port'):
            host = cleaned.get('chroma_host', current('chroma_host'))
            port = cleaned.get('chroma_port', current('chroma_port'))
            if not _allowed('chroma_host', host, port):
                errors[key] = 'Chroma host and port must be in the deployment allowlist.'
        elif not _allowed(key, value):
            errors[key] = 'Endpoint is not in the deployment allowlist.'
    for endpoint, secret, env in [('jenkins_url', 'jenkins_token', 'JENKINS_TOKEN'),
            ('langfuse_base_url', 'langfuse_secret_key', 'LANGFUSE_SECRET_KEY')]:
        if endpoint in cleaned and cleaned[endpoint] != current(endpoint):
            if get_setting(secret, os.getenv(env, '')) and not cleaned.get(secret):
                errors[secret] = 'Re-enter a credential for the new endpoint; existing credentials cannot be reused automatically.'
        if secret in cleaned:
            effective = cleaned.get(endpoint, current(endpoint))
            if not _allowed(endpoint, effective):
                errors[secret] = 'Credential destination must be in the deployment allowlist.'
    for secret in SECRET_FIELDS.intersection(cleaned):
        try:
            from apps.mcp.secrets import credential_cipher
            if credential_cipher() is None:
                raise ValueError('Missing key')
        except Exception:
            errors[secret] = 'Configure a valid OPSHUB_CREDENTIAL_KEY on the server before saving credentials.'
        if cleaned[secret].startswith(('enc:v1:', 'enc:v2:')):
            errors[secret] = 'Enter the actual credential, not an encrypted database value.'
    if cleaned.get('auto_remediate') not in (None, '0'):
        errors['auto_remediate'] = 'Automatic remediation cannot be enabled from this console.'
    if 'embedding_engine' in cleaned:
        errors['embedding_engine'] = 'Embedding changes require a separately planned index migration.'
    return errors


def probe_data(service):
    key = SERVICE_KEYS.get(service)
    if not key:
        return None
    value = current(key)
    port = current('chroma_port') if service == 'chroma' else None
    if not _allowed(key, value, port):
        return None
    data = {'service': service, key: value, '_saved_only': True}
    if service == 'chroma':
        data['chroma_port'] = port
    if service == 'jenkins':
        data['jenkins_user'] = current('jenkins_user')
        data['jenkins_token'] = get_setting('jenkins_token', os.getenv('JENKINS_TOKEN', ''))
    if service == 'langfuse':
        data['langfuse_public_key'] = current('langfuse_public_key')
        data['langfuse_secret_key'] = get_setting('langfuse_secret_key', os.getenv('LANGFUSE_SECRET_KEY', ''))
    return data
