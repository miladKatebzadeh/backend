"""Session-authenticated presentation for the existing knowledge domain."""
from django.contrib import messages
from django.core.exceptions import PermissionDenied
from django.core.paginator import Paginator
from django.db.models import Count, Q
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.http import require_http_methods, require_safe, require_POST
from rest_framework.exceptions import ValidationError

from apps.audit.models import AuditEvent
from apps.knowledge.document_service import archive_document, ingest_document, update_document
from apps.knowledge.models import KnowledgeCollection, KnowledgeDocument
from apps.knowledge.retrieval import retrieve_runbooks
from apps.knowledge.serializers import KnowledgeDocumentSerializer
from .forms import CollectionForm, DocumentForm
from .views import operator_view


def _permission(request, name):
    if not request.user.has_perm('knowledge.' + name):
        raise PermissionDenied


def _documents():
    return KnowledgeDocument.objects.filter(archived_at__isnull=True, collection__archived_at__isnull=True).select_related('collection')


def _error(form, exc):
    detail = exc.detail
    if isinstance(detail, dict):
        for field, errors in detail.items():
            for error in errors if isinstance(errors, list) else [errors]:
                form.add_error(field if field in form.fields else None, str(error))
    else:
        for error in detail if isinstance(detail, list) else [detail]:
            form.add_error(None, str(error))


@operator_view
@require_safe
def knowledge(request):
    query = request.GET.get('q', '').strip()[:300]
    collection = request.GET.get('collection', '')
    mode = request.GET.get('mode', 'text')
    rows = _documents().order_by('-updated_at', '-pk')
    if collection.isascii() and collection.isdigit() and len(collection) <= 18:
        rows = rows.filter(collection_id=int(collection))
    else:
        collection = ''
    retrieval_source = ''
    if query and mode == 'semantic':
        result = retrieve_runbooks(query, limit=50)
        ids = list(dict.fromkeys(hit['document_id'] for hit in result.get('results', []) if hit.get('document_id') is not None))
        found = {row.pk: row for row in rows.filter(pk__in=ids)}
        rows = [found[pk] for pk in ids if pk in found]
        retrieval_source = result.get('source', 'none')
    elif query:
        rows = rows.filter(Q(title__icontains=query) | Q(content__icontains=query))
    page = Paginator(rows, 20).get_page(request.GET.get('page'))
    params = request.GET.copy()
    params.pop('page', None)
    collections = KnowledgeCollection.objects.filter(archived_at__isnull=True).annotate(
        active_count=Count('documents', filter=Q(documents__archived_at__isnull=True))).order_by('name')
    return render(request, 'dashboard/knowledge.html', {'page': page, 'query': query,
        'collection': collection, 'mode': mode, 'collections': collections,
        'params': params.urlencode(), 'retrieval_source': retrieval_source})


@operator_view
@require_safe
def document_detail(request, pk):
    document = get_object_or_404(_documents(), pk=pk)
    return render(request, 'dashboard/document_detail.html', {'document': document})


@operator_view
@require_http_methods(['GET', 'POST'])
def document_create(request):
    _permission(request, 'add_knowledgedocument')
    # Ingestion may deduplicate and update an existing runbook.
    _permission(request, 'change_knowledgedocument')
    form = DocumentForm(request.POST or None, request.FILES or None)
    if request.method == 'POST' and form.is_valid():
        data = form.cleaned_data
        try:
            document, updated, count = ingest_document(data, data.get('file'),
                actor=request.user.get_username(), collection_id=data['collection'].pk if data['collection'] else None)
        except ValidationError as exc:
            _error(form, exc)
        else:
            messages.success(request, 'Existing runbook updated.' if updated else 'Runbook saved.')
            if not count:
                messages.warning(request, 'Saved in SQL; vector indexing was not confirmed.')
            return redirect('dashboard:document_detail', pk=document.pk)
    return render(request, 'dashboard/document_form.html', {'form': form, 'heading': 'Ingest runbook'},
        status=400 if request.method == 'POST' else 200)


@operator_view
@require_http_methods(['GET', 'POST'])
def document_edit(request, pk):
    _permission(request, 'change_knowledgedocument')
    document = get_object_or_404(_documents(), pk=pk)
    metadata = document.metadata if isinstance(document.metadata, dict) else {}
    form = DocumentForm(request.POST if request.method == 'POST' else None, editing=True,
        initial={'title': document.title, 'content': document.content, 'source': metadata.get('source', '')})
    if request.method == 'POST' and form.is_valid():
        data = form.cleaned_data
        serializer = KnowledgeDocumentSerializer(document, data={'title': data['title'], 'content': data['content']}, partial=True)
        try:
            serializer.is_valid(raise_exception=True)
            document, count = update_document(serializer, actor=request.user.get_username(), source=data['source'])
        except ValidationError as exc:
            _error(form, exc)
        else:
            messages.success(request, 'Runbook updated.')
            if not count:
                messages.warning(request, 'Saved in SQL; vector indexing was not confirmed.')
            return redirect('dashboard:document_detail', pk=document.pk)
    return render(request, 'dashboard/document_form.html', {'form': form, 'heading': 'Edit runbook', 'document': document},
        status=400 if request.method == 'POST' else 200)


@operator_view
@require_POST
def document_archive(request, pk):
    _permission(request, 'delete_knowledgedocument')
    document = get_object_or_404(_documents(), pk=pk)
    if request.POST.get('confirm') != 'yes':
        return render(request, 'dashboard/document_detail.html', {'document': document,
            'archive_error': 'Explicit confirmation is required.'}, status=400)
    archive_document(document, actor=request.user.get_username())
    messages.success(request, 'Runbook archived. It is no longer listed in the active knowledge base.')
    return redirect('dashboard:knowledge')


@operator_view
@require_http_methods(['GET', 'POST'])
def collection_form(request, pk=None):
    _permission(request, 'change_knowledgecollection' if pk is not None else 'add_knowledgecollection')
    instance = get_object_or_404(KnowledgeCollection, pk=pk, archived_at__isnull=True) if pk is not None else None
    form = CollectionForm(request.POST if request.method == 'POST' else None, instance=instance)
    if request.method == 'POST' and form.is_valid():
        from django.db import transaction
        with transaction.atomic():
            collection = form.save()
            AuditEvent.objects.create(actor=request.user.get_username(), action='update' if instance else 'create',
                resource_type='knowledge_collection', resource_id=str(collection.pk))
        messages.success(request, 'Collection saved.')
        return redirect('dashboard:knowledge')
    return render(request, 'dashboard/document_form.html', {'form': form,
        'heading': 'Edit collection' if instance else 'New collection'},
        status=400 if request.method == 'POST' else 200)
