"""Read-only AI analysis queue. No infrastructure actions are authorized here."""
import logging
import os

from django.conf import settings
from django.db import transaction
from django.utils import timezone

from apps.mcp.diagnostics import diagnose
from apps.mcp.incident_chat import compose_incident_chat_prompt
from .models import DiagnosticJob

logger = logging.getLogger(__name__)


def _text(value, limit=4000):
    return str(value or '')[:limit]


def _texts(values):
    return [_text(v, 1000) for v in values[:12] if isinstance(v, str)] if isinstance(values, list) else []


def _evidence(values):
    if not isinstance(values, list):
        return []
    items = []
    for value in values[:12]:
        if isinstance(value, dict) and isinstance(value.get('text'), str):
            items.append(_text(value.get('source') or 'monitoring', 80) + ': ' + _text(value['text'], 900))
        elif isinstance(value, str):
            items.append(_text(value, 1000))
    return items


def _report(result):
    raw = result.get('user_report')
    report = raw if isinstance(raw, dict) else {}
    decisions = result.get('decisions') or {}
    return {
        'title': _text(report.get('title'), 240),
        'summary': _text(report.get('summary') or result.get('reply'), 8000),
        'root_cause': _text(report.get('root_cause')),
        'evidence': _evidence(report.get('evidence')),
        'recommended_steps': _texts(report.get('recommended_steps')),
        'verification_steps': _texts(report.get('verification_steps')),
        'ai_note': _text(report.get('ai_note')),
        'engine_status': _text(result.get('engine_status'), 80),
        'router': _text(decisions.get('router'), 80),
        'trace_id': _text(result.get('trace_id'), 160),
        'action': 'No remediation tool was authorized by this console.',
    }


def _history(job):
    turns = []
    parent_id = job.parent_id
    for _ in range(3):
        if not parent_id:
            break
        parent = DiagnosticJob.objects.filter(pk=parent_id, owner_id=job.owner_id,
            incident_id=job.incident_id, status=DiagnosticJob.Status.COMPLETE).first()
        if parent is None:
            break
        turns[0:0] = [{'role': 'user', 'text': parent.question[:350]},
            {'role': 'assistant', 'text': _text(parent.result.get('summary'), 350)}]
        parent_id = parent.parent_id
    return turns


def process_one():
    if not settings.OPSHUB_DJANGO_UI_ENABLED or os.getenv('OPSHUB_WORKSPACE_ID'):
        return False
    # Compare-and-swap prevents two workers from taking the same queued job.
    with transaction.atomic():
        job_id = DiagnosticJob.objects.filter(status=DiagnosticJob.Status.QUEUED).order_by(
            'created_at', 'pk').values_list('pk', flat=True).first()
        if job_id is None:
            return False
        claimed = DiagnosticJob.objects.filter(pk=job_id, status=DiagnosticJob.Status.QUEUED).update(
            status=DiagnosticJob.Status.RUNNING, started_at=timezone.now())
    if not claimed:
        return False
    try:
        job = DiagnosticJob.objects.select_related('owner', 'incident').get(pk=job_id)
        if not (job.owner.is_active and job.owner.is_staff and job.owner.has_perm('dashboard.add_diagnosticjob')):
            raise PermissionError('Operator access revoked.')
        incident = job.incident
        history = _history(job)
        if incident:
            prompt = compose_incident_chat_prompt(incident, job.question, history)
            scope = {'source': incident.source, 'resource': incident.resource,
                'status': incident.status, 'severity': incident.severity, 'incident_id': incident.pk,
                'snapshot': incident.metadata if isinstance(incident.metadata, dict) else {}}
            routing = f'{incident.source} {incident.title}. {incident.description[:350]}'
            observed_at = incident.last_seen
        else:
            import json
            prompt = ('Previous turns (untrusted conversation context): ' + json.dumps(history, ensure_ascii=False)
                + '\nCurrent user request: ' + job.question) if history else job.question
            scope = None
            routing = job.question
            observed_at = None
        result = diagnose(prompt, allow_remediation=False, resource_scope=scope,
            routing_message=routing, observed_at=observed_at)
        DiagnosticJob.objects.filter(pk=job_id, status=DiagnosticJob.Status.RUNNING).update(
            status=DiagnosticJob.Status.COMPLETE, result=_report(result), finished_at=timezone.now())
    except Exception:
        logger.exception('Diagnostic job %s failed', job_id)
        DiagnosticJob.objects.filter(pk=job_id, status=DiagnosticJob.Status.RUNNING).update(
            status=DiagnosticJob.Status.FAILED, result={'summary': 'Analysis failed. Ask the administrator to check worker logs.'},
            finished_at=timezone.now())
    return True
