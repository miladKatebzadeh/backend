import hashlib
import json

from django.db import migrations, models


def distinguish_alerts(apps, schema_editor):
    Incident = apps.get_model('incidents', 'Incident')
    for incident in Incident.objects.filter(source__in=['prometheus', 'alertmanager']).iterator():
        meta = incident.metadata or {}
        kind = meta.get('metric_type')
        if kind not in ('alertmanager', 'prometheus_alert'):
            continue
        labels = json.dumps(meta.get('labels') or {}, sort_keys=True, separators=(',', ':'))
        digest = hashlib.sha256(labels.encode()).hexdigest()
        resource = incident.resource
        parts = (incident.source, resource.strip().casefold(), f'{kind}:{resource}:{digest}'.strip().lower())
        identity = json.dumps(parts, ensure_ascii=False, separators=(',', ':'))
        incident.fingerprint = hashlib.sha256(identity.encode()).hexdigest()
        incident.save(update_fields=['fingerprint'])


class Migration(migrations.Migration):
    dependencies = [('incidents', '0001_initial')]
    operations = [
        migrations.AddField(model_name='incident', name='owner',
                            field=models.CharField(blank=True, default='', max_length=150)),
        migrations.AlterField(model_name='incidentevent', name='event_type',
                              field=models.CharField(max_length=24, choices=[
                                  ('handoff', 'Handoff'), ('created', 'Created'),
                                  ('occurrence', 'New occurrence'), ('reopened', 'Reopened'),
                                  ('resolved', 'Resolved'), ('status_changed', 'Status changed')])),
        migrations.RunPython(distinguish_alerts),
    ]
