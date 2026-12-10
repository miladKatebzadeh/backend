from django import forms
from django.contrib import messages
from django.core.exceptions import PermissionDenied
from django.core.paginator import Paginator
from django.db import IntegrityError, transaction
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.http import require_http_methods, require_safe

from apps.incidents.models import Incident
from .models import DiagnosticJob
from .views import operator_view


class QuestionForm(forms.Form):
    question = forms.CharField(max_length=4000, widget=forms.Textarea(attrs={'rows': 5}))


def _allowed(request):
    if not request.user.has_perm('dashboard.add_diagnosticjob'):
        raise PermissionDenied


@operator_view
@require_http_methods(['GET', 'POST'])
def ai_lab(request, incident_id=None, parent_id=None):
    _allowed(request)
    parent = None
    incident = None
    if parent_id is not None:
        parent = get_object_or_404(DiagnosticJob, pk=parent_id, owner=request.user, status=DiagnosticJob.Status.COMPLETE)
        incident = parent.incident
    elif incident_id is not None:
        incident = get_object_or_404(Incident, pk=incident_id)
    form = QuestionForm(request.POST if request.method == 'POST' else None)
    if request.method == 'POST' and form.is_valid():
        try:
            with transaction.atomic():
                job = DiagnosticJob.objects.create(owner=request.user, incident=incident, parent=parent,
                    question=form.cleaned_data['question'])
        except IntegrityError:
            if not DiagnosticJob.objects.filter(owner=request.user, status__in=['queued', 'running']).exists():
                raise
            form.add_error(None, 'An analysis is already queued or running. Open it from your recent analyses.')
        else:
            messages.success(request, 'Analysis queued. No remediation has been authorized.')
            return redirect('dashboard:diagnostic_detail', pk=job.pk)
    jobs = Paginator(DiagnosticJob.objects.filter(owner=request.user).select_related('incident'), 20).get_page(request.GET.get('page'))
    return render(request, 'dashboard/ai_lab.html', {'form': form, 'incident': incident, 'parent': parent, 'jobs': jobs},
        status=400 if request.method == 'POST' else 200)


@operator_view
@require_safe
def diagnostic_detail(request, pk):
    _allowed(request)
    job = get_object_or_404(DiagnosticJob.objects.select_related('incident'), pk=pk, owner=request.user)
    return render(request, 'dashboard/diagnostic_detail.html', {'job': job})
