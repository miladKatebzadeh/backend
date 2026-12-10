from django.conf import settings
from django.db import models


class DiagnosticJob(models.Model):
    class Status(models.TextChoices):
        QUEUED = 'queued', 'Queued'
        RUNNING = 'running', 'Running'
        COMPLETE = 'complete', 'Complete'
        FAILED = 'failed', 'Failed'

    owner = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)
    incident = models.ForeignKey('incidents.Incident', null=True, blank=True, on_delete=models.PROTECT)
    parent = models.ForeignKey('self', null=True, blank=True, on_delete=models.SET_NULL)
    question = models.CharField(max_length=4000)
    status = models.CharField(max_length=12, choices=Status.choices, default=Status.QUEUED)
    result = models.JSONField(default=dict, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    started_at = models.DateTimeField(null=True, blank=True)
    finished_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ['-created_at', '-pk']
        constraints = [
            models.UniqueConstraint(fields=['owner'], condition=models.Q(status__in=['queued', 'running']),
                name='dashboard_one_active_diagnostic_per_user'),
        ]
        indexes = [models.Index(fields=['status', 'created_at'], name='dashboard_diag_queue_idx')]
