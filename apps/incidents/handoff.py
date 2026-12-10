"""Shared incident handoff operation for API and HTML views."""
from django.db import transaction
from django.shortcuts import get_object_or_404

from .models import Incident, IncidentEvent


class HandoffError(ValueError):
    def __init__(self, message, status_code=400):
        super().__init__(message)
        self.status_code = status_code


def handoff_incident(incident_id, actor, *, take=False, note='', target_status=None):
    if not isinstance(take, bool) or not isinstance(note, str) or len(note) > 2000:
        raise HandoffError('Invalid handoff. Notes are limited to 2000 characters.')
    note = note.strip()
    if target_status is None and not (note or take):
        raise HandoffError('Provide a status, assignment or handoff note.')
    allowed_statuses = {Incident.Status.ACKNOWLEDGED, Incident.Status.INVESTIGATING}
    if target_status is not None and (not isinstance(target_status, str) or target_status not in allowed_statuses):
        raise HandoffError('Only acknowledged and investigating status changes are allowed from the dashboard.')
    with transaction.atomic():
        incident = get_object_or_404(
            Incident.objects.select_for_update(),
            pk=incident_id,
        )
        if incident.status == Incident.Status.RESOLVED:
            raise HandoffError('A resolved incident cannot be changed from the dashboard.', 409)

        previous_status = incident.status
        if take and incident.owner != actor:
            previous_owner = incident.owner
            incident.owner = actor
            incident.save(update_fields=["owner", "updated_at"])
            IncidentEvent.objects.create(incident=incident, event_type=IncidentEvent.EventType.HANDOFF,
                                         actor=actor, message=f"{actor} took ownership.",
                                         payload={"previous_owner": previous_owner, "owner": actor})
        if note:
            IncidentEvent.objects.create(incident=incident, event_type=IncidentEvent.EventType.HANDOFF,
                                         actor=actor, message=note)
        if target_status is not None and previous_status != target_status:
            incident.status = target_status
            incident.save(update_fields=["status", "updated_at"])
            IncidentEvent.objects.create(
                incident=incident,
                event_type=IncidentEvent.EventType.STATUS_CHANGED,
                actor=actor,
                message=f"Status changed from {previous_status} to {target_status}.",
                payload={"from": previous_status, "to": target_status},
            )


    return incident
