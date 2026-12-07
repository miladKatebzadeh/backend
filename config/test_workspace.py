import os
from unittest.mock import patch

from django.test import Client, TestCase

from apps.knowledge.chroma import collection_name
from apps.mcp.models import SystemSetting


class RuntimeBoundaryTests(TestCase):
    def test_worker_pins_database_and_separates_vectors(self):
        a, b = 'a' * 32, 'b' * 32
        client = Client()
        with patch.dict(os.environ, OPSHUB_WORKSPACE_ID=a, OPSHUB_API_KEY='test-secret'):
            self.assertEqual(client.get('/api/health/').status_code, 403)
            headers = {'HTTP_X_OPSHUB_WORKSPACE': a, 'HTTP_X_API_KEY': 'test-secret'}
            response = client.get('/api/health/', **headers)
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response['X-OpsHub-Workspace'], a)
            self.assertEqual(collection_name(), 'opshub_' + a)
            self.assertEqual(SystemSetting.objects.get(key='hosted_workspace_binding').value, a)
        with patch.dict(os.environ, OPSHUB_WORKSPACE_ID=b, OPSHUB_API_KEY='test-secret'):
            headers['HTTP_X_OPSHUB_WORKSPACE'] = b
            self.assertEqual(client.get('/api/health/', **headers).status_code, 409)

    def test_local_mode_preserves_existing_behavior(self):
        with patch.dict(os.environ, OPSHUB_WORKSPACE_ID=''):
            self.assertEqual(Client().get('/api/health/').status_code, 200)
            self.assertEqual(collection_name(), 'devops_knowledge_base')
            self.assertEqual(Client().get('/api/health/', HTTP_X_OPSHUB_WORKSPACE='a'*32).status_code, 403)
