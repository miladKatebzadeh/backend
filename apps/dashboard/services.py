"""Read-only presentation queries. Do not mutate the monitored infrastructure."""
from django.db.models import OuterRef, Subquery
from django.utils import timezone

from apps.collector.models import DockerMetric, JenkinsBuild, PrometheusAlert, SourceHeartbeat
from apps.incidents.models import Incident
from apps.incidents.services import telemetry_cutoff

SOURCES = (
    ('docker', 'Docker'), ('jenkins', 'Jenkins'),
    ('prometheus_metrics', 'Prometheus metrics'),
    ('prometheus_alerts', 'Prometheus alerts'), ('alertmanager', 'Alertmanager'),
)


def telemetry_snapshot():
    cutoff = telemetry_cutoff()
    stamps = dict(SourceHeartbeat.objects.values_list('source', 'last_success'))
    sources = []
    for key, label in SOURCES:
        stamp = stamps.get(key)
        sources.append({
            'label': label, 'stamp': stamp,
            'status': ('fresh' if stamp >= cutoff else 'stale') if stamp else 'unknown',
        })
    docker_stamp = stamps.get('docker')
    # Current fleet must come from one successful collection, not historical containers.
    if docker_stamp:
        fleet = DockerMetric.objects.filter(timestamp=docker_stamp).order_by('container_name', '-pk')
        newest = fleet.filter(container_name=OuterRef('container_name')).order_by('-pk').values('pk')[:1]
        fleet = fleet.filter(pk=Subquery(newest))
    else:
        fleet = DockerMetric.objects.none()
    fresh = bool(docker_stamp and docker_stamp >= cutoff)
    active = fleet.filter(status='running').count() if fresh else None
    total = fleet.count() if fresh else None
    return {
        'generated_at': timezone.now(), 'sources': sources,
        'active': active, 'total': total,
        'open_incidents': Incident.objects.exclude(status=Incident.Status.RESOLVED).count(),
        'build_count': JenkinsBuild.objects.count(),
        'containers': list(fleet.values('container_name', 'status', 'cpu_percent', 'mem_usage_mb', 'timestamp')[:100]),
        'builds': list(JenkinsBuild.objects.order_by('-updated_at', '-pk').values('job_name', 'build_number', 'result', 'duration_ms', 'updated_at')[:10]),
        # Raw values only: do not infer utilization from arbitrary counters or assumed capacities.
        'metrics': list(PrometheusAlert.objects.filter(updated_at__gte=cutoff).order_by('-updated_at', '-pk').values('metric_name', 'value', 'updated_at')[:12]),
    }
