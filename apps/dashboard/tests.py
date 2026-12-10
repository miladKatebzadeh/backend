import os
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.test import Client, TestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from apps.collector.models import DockerMetric, SourceHeartbeat
from apps.incidents.models import Incident


@override_settings(OPSHUB_DJANGO_UI_ENABLED=True)
class DashboardTests(TestCase):
    def setUp(self):
        self.environment = patch.dict(os.environ, {'OPSHUB_WORKSPACE_ID': ''})
        self.environment.start()
        self.addCleanup(self.environment.stop)
        self.staff = get_user_model().objects.create_user('operator', password='test-pass', is_staff=True)
        self.user = get_user_model().objects.create_user('viewer', password='test-pass')

    def test_anonymous_cannot_view_telemetry_or_incidents(self):
        for name in ('index', 'telemetry', 'incidents'):
            response = self.client.get(reverse('dashboard:' + name))
            self.assertRedirects(response, reverse('dashboard:login') + '?next=' + reverse('dashboard:' + name), fetch_redirect_response=False)

    def test_non_staff_denied(self):
        self.client.force_login(self.user)
        self.assertEqual(self.client.get(reverse('dashboard:index')).status_code, 403)

    def test_dashboard_fresh_snapshot_and_safe_refresh(self):
        now = timezone.now()
        SourceHeartbeat.objects.create(source='docker', last_success=now)
        DockerMetric.objects.create(container_name='worker', status='running', timestamp=now)
        self.client.force_login(self.staff)
        for name in ('index', 'telemetry'):
            response = self.client.get(reverse('dashboard:' + name))
            self.assertContains(response, 'worker')
            self.assertContains(response, 'Running containers')
            self.assertEqual(response.context['snapshot']['active'], 1)
            self.assertIn('no-store', response.headers['Cache-Control'])

    def test_unknown_fleet_not_reported_as_zero(self):
        self.client.force_login(self.staff)
        response = self.client.get(reverse('dashboard:index'))
        self.assertIsNone(response.context['snapshot']['active'])

    def test_incident_search_and_escaping(self):
        now = timezone.now()
        incident = Incident.objects.create(fingerprint='example', source='docker', resource='worker',
            title='<script>alert(1)</script>', severity='high', first_seen=now, last_seen=now)
        self.client.force_login(self.staff)
        response = self.client.get(reverse('dashboard:incidents'), {'q': 'worker', 'severity': 'high'})
        self.assertContains(response, '&lt;script&gt;alert(1)&lt;/script&gt;')
        self.assertNotContains(response, '<script>alert(1)</script>')
        self.assertContains(self.client.get(reverse('dashboard:incident_detail', args=[incident.pk])), 'worker')
        self.assertEqual(self.client.post(reverse('dashboard:incident_detail', args=[incident.pk])).status_code, 405)

    def test_logout_requires_post_and_csrf(self):
        client = Client(enforce_csrf_checks=True)
        client.force_login(self.staff)
        self.assertEqual(client.get(reverse('dashboard:logout')).status_code, 405)
        self.assertEqual(client.post(reverse('dashboard:logout')).status_code, 403)

    @override_settings(OPSHUB_DJANGO_UI_ENABLED=False)
    def test_opt_out(self):
        self.assertEqual(self.client.get(reverse('dashboard:login')).status_code, 404)

    def test_legacy_health_route_retained(self):
        self.assertEqual(self.client.get('/api/health/').status_code, 200)
