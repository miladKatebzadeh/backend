"""Tool catalog and draft editing only. No execution or activation endpoint."""
from django import forms
from django.contrib import messages
from django.core.exceptions import PermissionDenied
from django.core.paginator import Paginator
from django.db import IntegrityError, transaction
from django.db.models import Max
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.http import require_http_methods, require_POST, require_safe

from apps.audit.models import AuditEvent
from apps.mcp.models import MCPTool, MCPToolVersion
from .views import operator_view


class ToolForm(forms.ModelForm):
    description = forms.CharField(max_length=4000, required=False, widget=forms.Textarea(attrs={'rows': 4}))
    code = forms.CharField(max_length=30000, required=False, strip=False, widget=forms.Textarea(attrs={'rows': 16}))

    class Meta:
        model = MCPTool
        fields = ('name', 'description', 'code')


def _permit(request, permission):
    if not request.user.has_perm('mcp.' + permission):
        raise PermissionDenied


@operator_view
@require_safe
def tools(request):
    _permit(request, 'view_mcptool')
    page = Paginator(MCPTool.objects.order_by('-updated_at', '-pk'), 25).get_page(request.GET.get('page'))
    return render(request, 'dashboard/tools.html', {'page': page})


@operator_view
@require_safe
def tool_detail(request, pk):
    _permit(request, 'view_mcptool')
    tool = get_object_or_404(MCPTool, pk=pk)
    versions = tool.versions.order_by('-version')[:20]
    return render(request, 'dashboard/tool_detail.html', {'tool': tool, 'versions': versions})


@operator_view
@require_http_methods(['GET', 'POST'])
def tool_form(request, pk=None):
    _permit(request, 'view_mcptool')
    _permit(request, 'change_mcptool' if pk is not None else 'add_mcptool')
    instance = get_object_or_404(MCPTool, pk=pk, archived_at__isnull=True, status__in=['draft', 'disabled']) if pk is not None else None
    form = ToolForm(request.POST if request.method == 'POST' else None, instance=instance)
    if request.method == 'POST' and form.is_valid():
        try:
            with transaction.atomic():
                if pk is not None:
                    tool = get_object_or_404(MCPTool.objects.select_for_update(), pk=pk,
                        archived_at__isnull=True, status__in=['draft', 'disabled'])
                    for field in ('name', 'description', 'code'):
                        setattr(tool, field, form.cleaned_data[field])
                else:
                    tool = form.save(commit=False)
                tool.status = 'draft'
                tool.save()
                number = (tool.versions.aggregate(last=Max('version'))['last'] or 0) + 1
                MCPToolVersion.objects.create(tool=tool, version=number, description=tool.description, code=tool.code)
                AuditEvent.objects.create(actor=request.user.get_username(), action='update' if pk is not None else 'create',
                    resource_type='mcp_tool', resource_id=str(tool.pk), payload={'version': number, 'status': 'draft'})
        except IntegrityError:
            form.add_error(None, 'Conflicting tool name or version. Reload and try again.')
        else:
            messages.success(request, 'Draft saved. Activation and execution are not available in this console.')
            return redirect('dashboard:tool_detail', pk=tool.pk)
    return render(request, 'dashboard/document_form.html', {'form': form, 'heading': 'Edit tool draft' if pk is not None else 'New tool draft'},
        status=400 if request.method == 'POST' else 200)


@operator_view
@require_POST
def tool_archive(request, pk):
    _permit(request, 'view_mcptool')
    _permit(request, 'delete_mcptool')
    if request.POST.get('confirm') != 'yes':
        return render(request, 'dashboard/tool_detail.html', {'tool': get_object_or_404(MCPTool, pk=pk),
            'archive_error': 'Explicit confirmation is required.'}, status=400)
    with transaction.atomic():
        tool = get_object_or_404(MCPTool.objects.select_for_update(), pk=pk, archived_at__isnull=True)
        tool.status = 'archived'
        tool.archived_at = timezone.now()
        tool.save(update_fields=['status', 'archived_at', 'updated_at'])
        AuditEvent.objects.create(actor=request.user.get_username(), action='delete', resource_type='mcp_tool',
            resource_id=str(tool.pk), payload={'mode': 'soft_delete'})
    messages.success(request, 'Tool archived.')
    return redirect('dashboard:tool_detail', pk=pk)
