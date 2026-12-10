import json
import os
from unittest.mock import Mock, patch

from cryptography.fernet import Fernet
from django.contrib.auth import get_user_model
from django.contrib.auth.models import Permission
from django.test import Client, TestCase, override_settings
from django.urls import reverse

from apps.audit.models import AuditEvent
from apps.mcp.models import SystemSetting, get_setting, set_setting
from apps.mcp.secrets import encrypt_secret, decrypt_secret


@override_settings(OPSHUB_DJANGO_UI_ENABLED=True)
class MigrationPhaseFourTests(TestCase):
    def setUp(self):
        self.key = Fernet.generate_key().decode()
        env = patch.dict(os.environ, {
            'OPSHUB_WORKSPACE_ID': '', 'OPSHUB_API_KEY': '', 'OPSHUB_CREDENTIAL_KEY': self.key,
            'JENKINS_TOKEN': '', 'LANGFUSE_SECRET_KEY': '', 'JENKINS_USER': '',
            'OPSHUB_UI_ALLOWED_ENDPOINTS': json.dumps({
                'jenkins_url': ['https://jenkins.internal', 'https://jenkins-new.internal'],
                'ollama_host': ['http://ollama:11434'],
                'chroma_host': ['chroma:8001'],
            }),
        })
        env.start()
        self.addCleanup(env.stop)
        self.user = get_user_model().objects.create_user('settings-operator', is_staff=True)
        self.user.user_permissions.add(*Permission.objects.filter(
            content_type__app_label='mcp', codename__in=['view_systemsetting', 'change_systemsetting']))
        self.client.force_login(self.user)
        self.url = reverse('dashboard:settings')
        self.probe = reverse('dashboard:settings_probe')

    def test_permissions_and_csrf(self):
        viewer = get_user_model().objects.create_user('viewer', is_staff=True)
        self.client.force_login(viewer)
        self.assertEqual(self.client.get(self.url).status_code, 403)
        viewer.user_permissions.add(Permission.objects.get(content_type__app_label='mcp', codename='view_systemsetting'))
        self.assertEqual(self.client.get(self.url).status_code, 200)
        self.assertEqual(self.client.post(self.url, {'section': 'ollama'}).status_code, 403)
        self.assertEqual(self.client.post(self.probe, {'service': 'ollama'}).status_code, 403)
        csrf = Client(enforce_csrf_checks=True)
        csrf.force_login(self.user)
        self.assertEqual(csrf.post(self.url, {'section': 'ollama'}).status_code, 403)

    def test_endpoint_allowlist_and_atomic_validation(self):
        response = self.client.post(self.url, {'section': 'ollama', 'ollama_host': 'http://not-approved:11434',
            'ollama_model': 'qwen-test'})
        self.assertEqual(response.status_code, 400)
        self.assertFalse(SystemSetting.objects.filter(key='ollama_model').exists())
        response = self.client.post(self.url, {'section': 'ollama', 'ollama_host': 'http://ollama:11434/',
            'ollama_model': 'qwen-test'})
        self.assertEqual(response.status_code, 302)
        self.assertEqual(get_setting('ollama_host'), 'http://ollama:11434')
        self.assertEqual(get_setting('ollama_model'), 'qwen-test')
        self.assertTrue(AuditEvent.objects.filter(actor='settings-operator', resource_type='system_setting').exists())

    def test_metadata_and_query_rejected(self):
        for endpoint in ['http://169.254.169.254', 'http://ollama:11434?secret=x', 'http://user:pass@ollama:11434']:
            response = self.client.post(self.url, {'section': 'ollama', 'ollama_host': endpoint, 'ollama_model': 'qwen'})
            self.assertEqual(response.status_code, 400)
        self.assertFalse(SystemSetting.objects.filter(key='ollama_host').exists())

    def test_credentials_encrypted_masked_and_blank_preserved(self):
        payload = {'section': 'jenkins', 'jenkins_url': 'https://jenkins.internal',
            'jenkins_user': 'operator', 'jenkins_token': 'test-secret-token'}
        self.assertEqual(self.client.post(self.url, payload).status_code, 302)
        stored = SystemSetting.objects.get(key='jenkins_token').value
        self.assertTrue(stored.startswith('enc:v2:'))
        self.assertEqual(get_setting('jenkins_token'), 'test-secret-token')
        self.assertNotContains(self.client.get(self.url), 'test-secret-token')
        self.assertNotIn('test-secret-token', str(list(AuditEvent.objects.values_list('payload', flat=True))))
        payload['jenkins_token'] = ''
        self.assertEqual(self.client.post(self.url, payload).status_code, 302)
        self.assertEqual(SystemSetting.objects.get(key='jenkins_token').value, stored)
        payload['jenkins_url'] = 'https://jenkins-new.internal'
        self.assertEqual(self.client.post(self.url, payload).status_code, 400)
        self.assertEqual(get_setting('jenkins_url'), 'https://jenkins.internal')

    def test_missing_credential_key_fails_closed(self):
        with patch.dict(os.environ, {'OPSHUB_CREDENTIAL_KEY': ''}):
            result = self.client.post(self.url, {'section': 'jenkins', 'jenkins_url': 'https://jenkins.internal',
                'jenkins_user': 'operator', 'jenkins_token': 'test-secret-token'})
        self.assertEqual(result.status_code, 400)
        self.assertNotContains(result, 'test-secret-token', status_code=400)
        self.assertFalse(SystemSetting.objects.filter(key='jenkins_token').exists())

    def test_saved_probe_ignores_submitted_destination(self):
        set_setting('ollama_host', 'http://ollama:11434')
        response = Mock(status_code=200)
        response.json.return_value = {'models': [{'name': 'qwen-test'}]}
        with patch('apps.mcp.settings_service.requests.get', return_value=response) as get:
            result = self.client.post(self.probe, {'service': 'ollama', 'ollama_host': 'http://bad.internal'})
        self.assertContains(result, 'qwen-test')
        self.assertEqual(get.call_args.args[0], 'http://ollama:11434/api/tags')
        self.assertFalse(get.call_args.kwargs['allow_redirects'])
        self.assertEqual(get_setting('ollama_host'), 'http://ollama:11434')
        set_setting('ollama_host', 'http://bad.internal')
        with patch('apps.mcp.settings_service.requests.get') as get:
            self.assertEqual(self.client.post(self.probe, {'service': 'ollama'}).status_code, 400)
            get.assert_not_called()

    def test_redirect_not_reported_as_connected(self):
        set_setting('ollama_host', 'http://ollama:11434')
        with patch('apps.mcp.settings_service.requests.get', return_value=Mock(status_code=302)):
            result = self.client.post(self.probe, {'service': 'ollama'})
        self.assertContains(result, 'Connection failed or was rejected.')

    def test_chroma_port_pair_and_numeric_bounds(self):
        self.assertEqual(self.client.post(self.url, {'section': 'chroma', 'chroma_host': 'chroma', 'chroma_port': 8002}).status_code, 400)
        self.assertEqual(self.client.post(self.url, {'section': 'chroma', 'chroma_host': 'chroma', 'chroma_port': 8001}).status_code, 302)
        result = self.client.post(self.url, {'section': 'collector', 'scrape_interval': 1,
            'memory_min_mb': 1024, 'disk_min_gb': 5, 'cpu_max_percent': 85, 'tool_timeout': 60})
        self.assertEqual(result.status_code, 400)
        self.assertFalse(SystemSetting.objects.filter(key='scrape_interval').exists())

    def test_only_disable_remediation(self):
        set_setting('auto_remediate', '1')
        self.assertEqual(self.client.post(reverse('dashboard:disable_remediation'), {'auto_remediate': '1'}).status_code, 302)
        self.assertEqual(get_setting('auto_remediate'), '0')
        self.assertEqual(self.client.post(self.url, {'section': 'auto_remediate', 'auto_remediate': '1'}).status_code, 400)
        self.assertEqual(get_setting('auto_remediate'), '0')

    def test_legacy_cipher_compatibility_and_wrong_key(self):
        with patch.dict(os.environ, {'OPSHUB_CREDENTIAL_KEY': ''}):
            legacy = encrypt_secret('legacy-test')
        self.assertTrue(legacy.startswith('enc:v1:'))
        self.assertEqual(decrypt_secret(legacy), 'legacy-test')
        modern = encrypt_secret('new-test')
        self.assertEqual(decrypt_secret(modern), 'new-test')
        with patch.dict(os.environ, {'OPSHUB_CREDENTIAL_KEY': Fernet.generate_key().decode()}):
            self.assertEqual(decrypt_secret(modern), '')
