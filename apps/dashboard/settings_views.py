"""Settings UI: explicit per-section saves and saved-target-only probes."""
from django import forms
from django.contrib import messages
from django.core.exceptions import PermissionDenied
from django.shortcuts import redirect, render
from django.views.decorators.http import require_http_methods, require_POST

from apps.mcp.settings_service import _stored_settings, save_settings, probe_settings
from .settings_policy import validate_changes, probe_data, SERVICE_KEYS
from .views import operator_view

SECTIONS = {
    'ollama': ('Ollama', ('ollama_host', 'ollama_model')),
    'docker': ('Docker', ('docker_host',)),
    'jenkins': ('Jenkins', ('jenkins_url', 'jenkins_user', 'jenkins_token')),
    'monitoring': ('Prometheus and Alertmanager', ('prometheus_url', 'alertmanager_url')),
    'chroma': ('ChromaDB', ('chroma_host', 'chroma_port')),
    'langfuse': ('Langfuse', ('langfuse_base_url', 'langfuse_public_key', 'langfuse_secret_key')),
    'collector': ('Collector and thresholds', ('scrape_interval', 'memory_min_mb', 'disk_min_gb', 'cpu_max_percent', 'tool_timeout')),
}
SECRET_FIELDS = {'jenkins_token', 'langfuse_secret_key'}
NUMBERS = {'chroma_port': (1, 65535), 'scrape_interval': (5, 3600),
    'memory_min_mb': (64, 1048576), 'disk_min_gb': (1, 100000), 'cpu_max_percent': (1, 100), 'tool_timeout': (5, 180)}
OPTIONAL = SECRET_FIELDS | {'jenkins_user', 'docker_host', 'alertmanager_url', 'langfuse_public_key'}
PROBES = {'ollama': ['ollama'], 'docker': ['docker'], 'jenkins': ['jenkins'],
    'monitoring': ['prometheus', 'alertmanager'], 'chroma': ['chroma'], 'langfuse': ['langfuse']}


def _authorize(request, write=False):
    if not request.user.has_perm('mcp.view_systemsetting') or (write and not request.user.has_perm('mcp.change_systemsetting')):
        raise PermissionDenied


def _form(section, values, data=None):
    form = forms.Form(data=data, initial={key: values.get(key, '') for key in SECTIONS[section][1]})
    for key in SECTIONS[section][1]:
        label = key.replace('_', ' ').capitalize()
        if key in SECRET_FIELDS:
            configured = values.get('jenkins_token_set' if key == 'jenkins_token' else 'langfuse_secret_set')
            form.fields[key] = forms.CharField(label=label, required=False, max_length=300,
                widget=forms.PasswordInput(render_value=False, attrs={'autocomplete': 'new-password'}),
                help_text=('Configured. ' if configured else 'Not configured. ') + 'Leave blank to keep the existing credential.')
        elif key in NUMBERS:
            low, high = NUMBERS[key]
            form.fields[key] = forms.IntegerField(label=label, min_value=low, max_value=high)
        else:
            form.fields[key] = forms.CharField(label=label, max_length=2048 if key.endswith(('url', 'host')) else 300,
                required=key not in OPTIONAL)
    return form


def _page(request, values, section=None, form=None, result=None, status=200):
    panels = [{'key': key, 'title': info[0], 'form': form if key == section else _form(key, values),
        'probes': PROBES.get(key, [])} for key, info in SECTIONS.items()]
    return render(request, 'dashboard/settings.html', {'panels': panels, 'values': values,
        'probe_result': result, 'can_edit': request.user.has_perm('mcp.change_systemsetting')}, status=status)


@operator_view
@require_http_methods(['GET', 'POST'])
def settings_page(request):
    _authorize(request, write=request.method == 'POST')
    values = _stored_settings()
    if request.method == 'GET':
        return _page(request, values)
    section = request.POST.get('section', '')
    if section not in SECTIONS:
        return _page(request, values, status=400)
    form = _form(section, values, request.POST)
    if form.is_valid():
        data = {}
        for key, value in form.cleaned_data.items():
            value = str(value)
            if key in SECRET_FIELDS:
                if value:
                    data[key] = value
            elif value != str(values.get(key, '')):
                data[key] = value
        # Check the original endpoint before normalization can discard unsafe URL components.
        from .settings_policy import ENDPOINT_KEYS, _canonical
        for key in ENDPOINT_KEYS.intersection(data):
            if key == 'chroma_port' or (key in ('docker_host', 'alertmanager_url') and not data[key]):
                continue
            try:
                _canonical(key, data[key])
            except ValueError as exc:
                form.add_error(key, str(exc))
        if not form.errors:
            if not data:
                messages.info(request, 'No settings changed.')
                return redirect('dashboard:settings')
            result = save_settings(data, actor=request.user.get_username(), validator=validate_changes, allow_reindex=False)
            if result.status_code == 200:
                messages.success(request, 'Settings saved.')
                for note in result.data.get('notes', []):
                    messages.info(request, note)
                return redirect('dashboard:settings')
            for key, error in result.data.get('errors', {}).items():
                form.add_error(key if key in form.fields else None, error)
            if not form.errors:
                form.add_error(None, 'Settings were not saved.')
    return _page(request, values, section, form, status=400)


@operator_view
@require_POST
def settings_probe(request):
    _authorize(request, write=True)
    service = request.POST.get('service', '')
    values = _stored_settings()
    data = probe_data(service)
    if data is None:
        return _page(request, values, result={'service': service if service in SERVICE_KEYS else 'Unknown',
            'status': 'blocked', 'message': 'Saved endpoint is not in the deployment allowlist.'}, status=400)
    # Deliberately ignore all submitted URL, token and model overrides.
    result = probe_settings(data).data
    safe = {'service': service, 'status': result.get('status', 'offline'),
        'latency_ms': result.get('latency_ms', 0),
        'message': 'Connection accepted.' if result.get('status') == 'connected' else 'Connection failed or was rejected.'}
    if service == 'ollama' and safe['status'] == 'connected':
        import re
        safe['models'] = [name for name in result.get('models', [])[:100] if isinstance(name, str) and re.fullmatch(r'[\w.\-:/]{1,120}', name)]
    return _page(request, values, result=safe)


@operator_view
@require_POST
def disable_remediation(request):
    _authorize(request, write=True)
    save_settings({'auto_remediate': '0'}, actor=request.user.get_username(), validator=validate_changes, allow_reindex=False)
    messages.success(request, 'Automatic remediation disabled in stored settings.')
    return redirect('dashboard:settings')
