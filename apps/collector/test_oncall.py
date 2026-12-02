from datetime import timedelta
from unittest.mock import Mock, patch

import requests
from django.test import TestCase
from django.utils import timezone

from apps.collector.models import DockerMetric, JenkinsBuild, JenkinsCursor, SourceHeartbeat
from apps.collector.tasks import StandaloneCollectorDaemon as Collector
from apps.incidents.models import Incident
from apps.incidents.services import sync_incidents_from_telemetry


def reply(payload):
    response = Mock(status_code=200)
    response.json.return_value = payload
    return response


class OnCallTelemetryTests(TestCase):
    @patch('apps.collector.tasks.get_setting', return_value='')
    @patch('apps.collector.tasks.requests.get')
    def test_alerts_with_shared_name_recover_independently(self, get, setting):
        def scrape(instances):
            alerts = [{'state': 'firing', 'labels': {'instance': host, 'alertname': 'DiskFull'}}
                      for host in instances]
            get.return_value = reply({'data': {'alerts': alerts}})
            Collector._collect_firing_alerts('http://prometheus')
            sync_incidents_from_telemetry()

        scrape(['a', 'b'])
        self.assertEqual(Incident.objects.filter(status='open').count(), 2)
        scrape(['b'])
        self.assertEqual(Incident.objects.get(status='resolved').metadata['labels']['instance'], 'a')
        self.assertEqual(Incident.objects.get(status='open').metadata['labels']['instance'], 'b')

    @patch('apps.collector.tasks.requests.get')
    def test_jenkins_gap_survives_retry_and_records_both_transitions(self, get):
        JenkinsBuild.objects.create(job_name='deploy', build_number=100, result='SUCCESS')
        latest = {'number': 102, 'result': 'SUCCESS'}
        get.side_effect = requests.Timeout()
        with self.assertRaises(requests.Timeout):
            Collector._catch_up_job('deploy', latest, 'http://jenkins', None)
        self.assertEqual(JenkinsCursor.objects.get().last_completed, 100)
        get.side_effect = [reply({'number': 101, 'result': 'FAILURE'}), Mock(status_code=503)]
        Collector._catch_up_job('deploy', latest, 'http://jenkins', None)
        Collector._catch_up_job('deploy', latest, 'http://jenkins', None)
        self.assertEqual(JenkinsBuild.objects.count(), 3)
        incident = Incident.objects.get()
        self.assertEqual(incident.status, 'resolved')
        self.assertEqual(incident.metadata['build_number'], 101)
        self.assertEqual(incident.metadata['recovery_build_number'], 102)
        self.assertEqual(list(incident.events.values_list('event_type', flat=True)), ['created', 'resolved'])

    def test_dashboard_marks_stale_fleet_and_distinguishes_service_health(self):
        stamp = timezone.now() - timedelta(hours=1)
        row = DockerMetric.objects.create(container_name='api', timestamp=stamp, status='running',
                                          raw_stats={'health_status': 'unhealthy'})
        beat = SourceHeartbeat.objects.create(source='docker', last_success=stamp)
        path = '/api/infrastructure/telemetry/'
        data = self.client.get(path).json()
        self.assertEqual(data['sources']['docker']['status'], 'stale')
        self.assertEqual(data['sources']['jenkins']['status'], 'unknown')
        self.assertEqual(data['metrics']['system_health'], '—')
        row.timestamp = beat.last_success = timezone.now()
        row.save()
        beat.save()
        data = self.client.get(path).json()
        self.assertEqual(data['sources']['docker']['status'], 'fresh')
        self.assertEqual(data['metrics']['system_health'], '100.0%')
        self.assertEqual(data['containers'][0][4], 'unhealthy')
        sync_incidents_from_telemetry()
        self.assertEqual(Incident.objects.get().status, 'open')
        row.raw_stats = {}
        row.save()
        sync_incidents_from_telemetry()
        self.assertEqual(Incident.objects.get().status, 'open')
        row.raw_stats = {'health_status': 'healthy'}
        row.save()
        sync_incidents_from_telemetry()
        self.assertEqual(Incident.objects.get().status, 'resolved')
