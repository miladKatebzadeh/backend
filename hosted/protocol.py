"""Operations a paired connector may perform against its own OpsHub instance."""
import json
import re
from urllib.parse import parse_qsl, urlsplit

MAX_BODY = 26 * 1024 * 1024
MAX_FRAME = 40 * 1024 * 1024
ROUTES = [
    ('GET', r'health/|infrastructure/telemetry/|incidents/|incidents/[0-9]+/|audit/events/'),
    ('PATCH', r'incidents/[0-9]+/'),
    ('GET', r'mcp/settings/|mcp/settings/models/|knowledge/documents/search/|knowledge/health/'),
    ('POST', r'mcp/settings/|mcp/settings/test/|mcp/chat/'),
    ('GET|POST', r'knowledge/(documents|collections)/'),
    ('GET|PATCH|DELETE', r'knowledge/(documents|collections)/[0-9]+/'),
]


def permitted(method, target, body):
    route = urlsplit(target)
    if (route.scheme or route.netloc or route.fragment or not route.path.startswith('/api/')
            or len(target) > 16000 or len(body) > MAX_BODY):
        return False
    path = route.path[5:]
    if not any(method in verbs.split('|') and re.fullmatch(pattern, path) for verbs, pattern in ROUTES):
        return False
    if any(k not in {'status', 'severity', 'source', 'limit', 'q', 'confirm', 'filtered_metrics',
                     'search', 'collection', 'collection_id', 'include_archived', 'page', 'archived'}
           for k, _ in parse_qsl(route.query)):
        return False
    if method == 'POST' and path in ('mcp/chat/', 'mcp/settings/'):
        try:
            data = json.loads(body)
        except (ValueError, UnicodeError):
            return False
        if not isinstance(data, dict):
            return False
        if path == 'mcp/chat/':
            return type(data.get('incident_id')) is int and data['incident_id'] > 0 and not data.get('remediate')
        return str(data.get('auto_remediate', '0')).lower() in ('0', 'false')
    return True
