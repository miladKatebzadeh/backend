from functools import wraps
import os

from django.conf import settings
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from django.core.paginator import Paginator
from django.db.models import Q
from django.http import Http404
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_safe

from apps.incidents.models import Incident
from .services import telemetry_snapshot


def ui_enabled(view):
    @wraps(view)
    def wrapped(request, *args, **kwargs):
        # The hosted gateway retains its separate authentication and workspace boundary.
        if not settings.OPSHUB_DJANGO_UI_ENABLED or os.getenv('OPSHUB_WORKSPACE_ID'):
            raise Http404
        return view(request, *args, **kwargs)
    return never_cache(wrapped)


def operator_view(view):
    @wraps(view)
    def checked(request, *args, **kwargs):
        if not request.user.is_active or not request.user.is_staff:
            raise PermissionDenied
        return view(request, *args, **kwargs)
    return ui_enabled(login_required(checked, login_url='dashboard:login'))


@ui_enabled
@require_safe
def root(request):
    return redirect('dashboard:index')


@operator_view
@require_safe
def index(request):
    return render(request, 'dashboard/index.html', {'snapshot': telemetry_snapshot()})


@operator_view
@require_safe
def telemetry(request):
    return render(request, 'dashboard/partials/telemetry.html', {'snapshot': telemetry_snapshot()})


@operator_view
@require_safe
def incidents(request):
    rows = Incident.objects.all()
    status = request.GET.get('status', '')
    severity = request.GET.get('severity', '')
    source = request.GET.get('source', '')
    search = request.GET.get('q', '').strip()[:200]
    if status == 'active':
        rows = rows.exclude(status=Incident.Status.RESOLVED)
    elif status in Incident.Status.values:
        rows = rows.filter(status=status)
    else:
        status = ''
    if severity in Incident.Severity.values:
        rows = rows.filter(severity=severity)
    else:
        severity = ''
    if source in Incident.Source.values:
        rows = rows.filter(source=source)
    else:
        source = ''
    if search:
        rows = rows.filter(Q(title__icontains=search) | Q(resource__icontains=search))
    page = Paginator(rows, 25).get_page(request.GET.get('page'))
    query = request.GET.copy()
    query.pop('page', None)
    return render(request, 'dashboard/incidents.html', {
        'page': page, 'query': query.urlencode(), 'status': status,
        'severity': severity, 'source': source, 'search': search,
        'statuses': Incident.Status.choices, 'severities': Incident.Severity.choices,
        'sources': Incident.Source.choices,
    })


@operator_view
@require_safe
def incident_detail(request, pk):
    incident = get_object_or_404(Incident, pk=pk)
    events = incident.events.order_by('-created_at', '-id')[:50]
    return render(request, 'dashboard/incident_detail.html', {'incident': incident, 'events': events})
