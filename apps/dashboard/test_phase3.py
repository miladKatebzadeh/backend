import os
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.contrib.auth.models import Permission
from django.core.management import call_command
from django.test import Client, TestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from apps.dashboard.diagnostic_jobs import process_one
from apps.dashboard.models import DiagnosticJob
from apps.incidents.models import Incident
from apps.mcp.models import MCPTool, MCPToolVersion
from apps.audit.models import AuditEvent


@override_settings(OPSHUB_DJANGO_UI_ENABLED=True)
class MigrationPhaseThreeTests(TestCase):
    def setUp(self):
        env = patch.dict(os.environ, {'OPSHUB_WORKSPACE_ID': '', 'OPSHUB_API_KEY': '', 'OPSHUB_DISABLE_LAYA': '1'})
        env.start()
        self.addCleanup(env.stop)
        self.operator = get_user_model().objects.create_user('operator', is_staff=True)
        self.operator.user_permissions.add(*Permission.objects.filter(codename__in=[
            'add_diagnosticjob', 'view_mcptool', 'add_mcptool', 'change_mcptool', 'delete_mcptool']))
        self.client.force_login(self.operator)
        now = timezone.now()
        self.incident = Incident.objects.create(fingerprint='phase3', source='docker',
            resource='worker', title='Worker stopped', first_seen=now, last_seen=now)

    def test_queue_and_worker_are_separate_and_read_only(self):
        path = reverse('dashboard:incident_ai', args=[self.incident.pk])
        with patch('apps.dashboard.diagnostic_jobs.diagnose') as diagnose:
            response = self.client.post(path, {'question': 'Analyze worker', 'remediate': 'true'})
            self.assertEqual(response.status_code, 302)
            diagnose.assert_not_called()
            job = DiagnosticJob.objects.get()
            self.assertEqual(job.status, 'queued')
            self.assertEqual(job.incident, self.incident)
            self.assertEqual(self.client.post(path, {'question': 'Another'}).status_code, 400)
            diagnose.return_value = {'engine_status': 'ok', 'decisions': {'router': 'keywords'},
                'trace_id': 'trace-test', 'user_report': {'title': 'Worker incident', 'summary': '<script>alert(1)</script>',
                'evidence': [{'text': 'Worker exited', 'source': 'docker'}], 'recommended_steps': ['Check logs']}}
            self.assertTrue(process_one())
            self.assertFalse(process_one())
            self.assertFalse(diagnose.call_args.kwargs['allow_remediation'])
            self.assertEqual(diagnose.call_args.kwargs['resource_scope']['resource'], 'worker')
            job.refresh_from_db()
            self.assertEqual(job.status, 'complete')
            detail = self.client.get(reverse('dashboard:diagnostic_detail', args=[job.pk]))
            self.assertContains(detail, 'docker: Worker exited')
            self.assertContains(detail, '&lt;script&gt;alert(1)&lt;/script&gt;')
            self.assertContains(detail, 'trace-test')

    def test_follow_up_includes_only_owned_prior_history(self):
        parent = DiagnosticJob.objects.create(owner=self.operator, incident=self.incident, question='Initial question',
            status='complete', result={'summary': 'Previous summary'})
        self.assertEqual(self.client.post(reverse('dashboard:ai_follow_up', args=[parent.pk]),
            {'question': 'Next question'}).status_code, 302)
        with patch('apps.dashboard.diagnostic_jobs.diagnose', return_value={'engine_status': 'offline'}) as diagnose:
            process_one()
            self.assertIn('Previous summary', diagnose.call_args.args[0])
            self.assertIn('Next question', diagnose.call_args.args[0])
            self.assertFalse(diagnose.call_args.kwargs['allow_remediation'])

    def test_other_operator_cannot_read_or_follow_up(self):
        job = DiagnosticJob.objects.create(owner=self.operator, question='Private', status='complete')
        other = get_user_model().objects.create_user('other', is_staff=True)
        other.user_permissions.add(Permission.objects.get(codename='add_diagnosticjob', content_type__app_label='dashboard'))
        self.client.force_login(other)
        self.assertEqual(self.client.get(reverse('dashboard:diagnostic_detail', args=[job.pk])).status_code, 404)
        self.assertEqual(self.client.post(reverse('dashboard:ai_follow_up', args=[job.pk]),
            {'question': 'Steal context'}).status_code, 404)
        self.assertNotContains(self.client.get(reverse('dashboard:ai_lab')), 'Private')

    def test_worker_failure_and_revoked_permission(self):
        job = DiagnosticJob.objects.create(owner=self.operator, question='Test')
        with patch('apps.dashboard.diagnostic_jobs.diagnose', side_effect=RuntimeError('internal secret')):
            self.assertTrue(process_one())
        job.refresh_from_db()
        self.assertEqual(job.status, 'failed')
        self.assertNotIn('internal secret', str(job.result))
        next_job = DiagnosticJob.objects.create(owner=self.operator, question='Second')
        self.operator.user_permissions.clear()
        with patch('apps.dashboard.diagnostic_jobs.diagnose') as diagnose:
            process_one()
            diagnose.assert_not_called()
        next_job.refresh_from_db()
        self.assertEqual(next_job.status, 'failed')

    def test_worker_command_once(self):
        DiagnosticJob.objects.create(owner=self.operator, question='Test')
        with patch('apps.dashboard.diagnostic_jobs.diagnose', return_value={'engine_status': 'ok'}):
            call_command('run_diagnostics_worker', once=True)
        self.assertEqual(DiagnosticJob.objects.get().status, 'complete')

    def test_csrf_and_staff_permission(self):
        client = Client(enforce_csrf_checks=True)
        client.force_login(self.operator)
        self.assertEqual(client.post(reverse('dashboard:ai_lab'), {'question': 'Test'}).status_code, 403)
        viewer = get_user_model().objects.create_user('viewer', is_staff=True)
        self.client.force_login(viewer)
        self.assertEqual(self.client.get(reverse('dashboard:ai_lab')).status_code, 403)
        self.assertEqual(self.client.get(reverse('dashboard:tools')).status_code, 403)

    def test_tool_draft_versioning_and_archive(self):
        response = self.client.post(reverse('dashboard:tool_create'), {'name': 'inspect_worker',
            'description': 'Inspect', 'code': 'print("hello")', 'status': 'active'})
        self.assertEqual(response.status_code, 302)
        tool = MCPTool.objects.get()
        self.assertEqual(tool.status, 'draft')
        self.assertEqual(tool.versions.count(), 1)
        self.assertEqual(self.client.post(reverse('dashboard:tool_edit', args=[tool.pk]),
            {'name': tool.name, 'description': 'New description', 'code': 'print("changed")', 'status': 'active'}).status_code, 302)
        tool.refresh_from_db()
        self.assertEqual(tool.status, 'draft')
        self.assertEqual(list(tool.versions.order_by('version').values_list('version', flat=True)), [1, 2])
        self.assertEqual(AuditEvent.objects.filter(actor='operator', resource_type='mcp_tool').count(), 2)
        path = reverse('dashboard:tool_archive', args=[tool.pk])
        self.assertEqual(self.client.get(path).status_code, 405)
        self.assertEqual(self.client.post(path).status_code, 400)
        self.assertEqual(self.client.post(path, {'confirm': 'yes'}).status_code, 302)
        tool.refresh_from_db()
        self.assertEqual(tool.status, 'archived')

    def test_active_tool_not_editable_and_draft_cannot_run_via_api(self):
        tool = MCPTool.objects.create(name='active-tool', status='active', code='original')
        self.assertEqual(self.client.post(reverse('dashboard:tool_edit', args=[tool.pk]),
            {'name': tool.name, 'code': 'changed'}).status_code, 404)
        tool.refresh_from_db()
        self.assertEqual(tool.code, 'original')
        draft = MCPTool.objects.create(name='draft-tool', status='draft', code='print("draft")')
        with patch('apps.mcp.views.MCPSandboxExecutor.execute_tool_safe') as execute:
            self.assertEqual(self.client.post(f'/api/mcp/tools/{draft.pk}/run/', {'target': 'worker'}).status_code, 400)
            execute.assert_not_called()
