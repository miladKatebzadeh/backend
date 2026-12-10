import ipaddress
import os
import re
import time
import uuid
from urllib.parse import urlparse

import requests
from django.utils import timezone
from rest_framework import decorators, response, status, viewsets

from apps.audit.models import AuditEvent
from apps.mcp.diagnostics import diagnose, reset_langfuse
from apps.mcp.models import MCPTool, MCPToolVersion, SystemSetting, get_setting, set_setting
from apps.mcp.runtime import MCPSandboxExecutor
from apps.mcp.serializers import MCPToolSerializer

from apps.mcp.settings_service import (
    _clean_setting, _stored_settings, save_settings, probe_settings,
)


class MCPToolViewSet(viewsets.ModelViewSet):
    serializer_class = MCPToolSerializer

    def get_queryset(self):
        queryset = MCPTool.objects.all().order_by('-updated_at')
        if self.request.query_params.get('include_archived') != 'true':
            queryset = queryset.filter(archived_at__isnull=True)
        return queryset

    def create(self, request, *args, **kwargs):
        data = request.data.copy()
        if not data.get('status'):
            data['status'] = 'active'
        if data.get('name'):
            data['name'] = data['name'].strip().replace(' ', '_')
        serializer = self.get_serializer(data=data)
        serializer.is_valid(raise_exception=True)
        self.perform_create(serializer)
        headers = self.get_success_headers(serializer.data)
        return response.Response(serializer.data, status=status.HTTP_201_CREATED, headers=headers)

    def perform_create(self, serializer):
        tool = serializer.save()
        MCPToolVersion.objects.create(
            tool=tool,
            version=1,
            description=tool.description or 'Initial tool',
            code=tool.code or '',
        )
        AuditEvent.objects.create(action='create', resource_type='mcp_tool', resource_id=str(tool.pk), payload={'name': tool.name})

    def update(self, request, *args, **kwargs):
        kwargs.pop('partial', True)
        instance = self.get_object()
        data = request.data.copy()
        if data.get('name'):
            data['name'] = data['name'].strip().replace(' ', '_')
        serializer = self.get_serializer(instance, data=data, partial=True)
        serializer.is_valid(raise_exception=True)
        self.perform_update(serializer)
        return response.Response(serializer.data)

    def perform_update(self, serializer):
        tool = serializer.save()
        last_version = tool.versions.order_by('-version').first()
        next_version = (last_version.version if last_version else 0) + 1
        MCPToolVersion.objects.create(tool=tool, version=next_version, description=tool.description, code=tool.code)
        AuditEvent.objects.create(
            action='update',
            resource_type='mcp_tool',
            resource_id=str(tool.pk),
            payload={'version': next_version},
        )

    def destroy(self, request, *args, **kwargs):
        tool = self.get_object()
        if request.query_params.get('confirm') != 'true':
            return response.Response({'detail': 'Deletion requires confirm=true.'}, status=status.HTTP_400_BAD_REQUEST)
        tool.archived_at = timezone.now()
        tool.status = 'archived'
        tool.save(update_fields=['archived_at', 'status', 'updated_at'])
        AuditEvent.objects.create(action='delete', resource_type='mcp_tool', resource_id=str(tool.pk), payload={'mode': 'soft_delete'})
        return response.Response(status=status.HTTP_204_NO_CONTENT)

    @decorators.action(detail=True, methods=['post'])
    def run(self, request, pk=None):
        tool = self.get_object()
        if tool.archived_at or tool.status != 'active':
            return response.Response({'detail': 'Only active tools can run.'}, status=status.HTTP_400_BAD_REQUEST)
        target = str(request.data.get('target') or '')
        return response.Response(MCPSandboxExecutor.execute_tool_safe(tool.code, {'TARGET_RESOURCE': target}))


def _wants_remediation(value):
    return str(value).lower() in ('1', 'true', 'yes', 'on')


def _action_payload(result):
    agent = result.get('agent_automation') or {}
    sandbox = agent.get('sandbox_output') or {}
    if not agent.get('agent_triggered'):
        return {
            'triggered': False,
            'tool': '',
            'success': False,
            'sandbox': sandbox.get('sandbox') or '',
            'resolved': False,
            'message': agent.get('error') or '',
        }
    parts = []
    if sandbox.get('stdout'):
        parts.append(str(sandbox['stdout']))
    if sandbox.get('error'):
        parts.append(str(sandbox['error']))
    if sandbox.get('warning'):
        parts.append(str(sandbox['warning']))
    if agent.get('checked') not in (None, 'running') and sandbox.get('success'):
        parts.append(f"Container is {agent.get('checked')}, so this is not marked resolved.")
    elif agent.get('resolved'):
        parts.append('Container is running.')
    elif agent.get('proof') == 'container state' and agent.get('checked') is None:
        parts.append('Docker could not be rechecked, so this is not marked resolved.')
    elif agent.get('proof') == 'not rechecked':
        parts.append('The tool finished. No external state was rechecked.')
    return {
        'triggered': True,
        'tool': agent.get('matched_tool') or '',
        'success': bool(sandbox.get('success')),
        'sandbox': sandbox.get('sandbox') or '',
        'resolved': bool(agent.get('resolved')),
        'message': '\n'.join(parts),
    }


@decorators.api_view(['POST'])
def mcp_ai_chat(request):
    message = request.data.get('message')
    if not isinstance(message, str) or not message.strip():
        return response.Response({'detail': 'Message payload cannot be empty.'}, status=400)
    user_message = message.strip()
    if len(user_message) > 4000:
        return response.Response({'detail': 'Message must be at most 4000 characters.'}, status=400)

    history = request.data.get('history', [])
    if not isinstance(history, list) or len(history) > 40:
        return response.Response({'detail': 'History must be a list of at most 40 turns.'}, status=400)

    incident = None
    incident_id = request.data.get('incident_id')
    if incident_id is not None:
        if isinstance(incident_id, bool) or not str(incident_id).strip().isdigit() or int(incident_id) <= 0:
            return response.Response({'detail': 'incident_id must be a positive integer.'}, status=400)

        from django.shortcuts import get_object_or_404
        from apps.incidents.models import Incident
        from apps.mcp.incident_chat import compose_incident_chat_prompt

        incident = get_object_or_404(Incident, pk=int(incident_id))
        user_message = compose_incident_chat_prompt(incident, user_message, history)

    auto = _wants_remediation(get_setting('auto_remediate', '0'))
    requested = _wants_remediation(request.data.get('remediate', ''))
    if requested and incident is not None and incident.status == 'resolved':
        return response.Response(
            {'detail': 'Incident is already resolved; remediation tools were not executed.'},
            status=409,
        )
    # Opening an Incident chat is diagnosis, not approval to execute a tool.
    # Incident-linked calls need an explicit remediation flag, even if auto mode is on.
    allow_remediation = requested if incident is not None else (auto or requested)
    resource_scope = ({
        'source': incident.source,
        'resource': incident.resource,
        'status': incident.status,
        'severity': incident.severity,
        'incident_id': incident.pk,
        'snapshot': incident.metadata if isinstance(incident.metadata, dict) else {},
    } if incident is not None else None)
    routing_message = (
        f"{incident.source} {incident.title}. {incident.description[:350]}"
        if incident is not None else None
    )
    result = diagnose(
        user_message,
        allow_remediation=allow_remediation,
        resource_scope=resource_scope,
        routing_message=routing_message,
        observed_at=incident.last_seen if incident is not None else None,
    )
    decisions = result.get('decisions') or {}
    return response.Response({
        'reply': result['reply'],
        'engine_status': result['engine_status'],
        'user_report': result.get('user_report'),
        'ollama_error': result.get('ollama_error'),
        'router': decisions.get('router', 'keywords'),
        'laya_model': decisions.get('laya_model', ''),
        'action': _action_payload(result),
        'incident_id': incident.pk if incident is not None else None,
        'trace_id': result.get('trace_id'),
    })


@decorators.api_view(['GET', 'POST'])
def save_system_settings(request):
    if request.method == 'GET':
        return response.Response(_stored_settings())
    return save_settings(request.data, actor=request.user.get_username() if request.user.is_authenticated else 'system')


@decorators.api_view(['POST'])
def test_system_settings(request):
    return probe_settings(request.data)


@decorators.api_view(['GET'])
def list_local_ollama_models(request):
    override = str(request.GET.get('host') or '').strip()
    if override:
        try:
            ollama_host = _clean_setting('ollama_host', override)
        except ValueError as exc:
            return response.Response({'status': 'invalid', 'models': [], 'message': str(exc)}, status=400)
    else:
        ollama_host = get_setting('ollama_host', os.getenv('OLLAMA_HOST', 'http://localhost:11434'))
    try:
        import ollama
        client = ollama.Client(host=ollama_host)
        local_models = client.list().get('models', [])
        model_tags = [item.get('model') for item in local_models if item.get('model')]
        return response.Response({'status': 'success', 'models': model_tags})
    except Exception as exc:
        return response.Response({'status': 'offline', 'models': [], 'message': exc.__class__.__name__})
