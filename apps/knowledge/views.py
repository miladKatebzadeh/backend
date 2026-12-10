from rest_framework import decorators, response, viewsets

from apps.knowledge.chroma import get_chroma_collection
from apps.knowledge.document_service import archive_document, ingest_document, update_document
from apps.knowledge.retrieval import retrieve_runbooks
from apps.knowledge.models import KnowledgeCollection, KnowledgeDocument
from apps.knowledge.serializers import KnowledgeCollectionSerializer, KnowledgeDocumentSerializer


def _actor(request):
    return request.user.get_username() if request.user.is_authenticated else 'system'


class CollectionViewSet(viewsets.ModelViewSet):
    serializer_class = KnowledgeCollectionSerializer
    queryset = KnowledgeCollection.objects.filter(archived_at__isnull=True).order_by('-updated_at')


class DocumentViewSet(viewsets.ModelViewSet):
    serializer_class = KnowledgeDocumentSerializer
    queryset = KnowledgeDocument.objects.all().order_by('-updated_at')

    def get_queryset(self):
        queryset = super().get_queryset()
        if self.request.query_params.get('include_archived') != 'true':
            queryset = queryset.filter(archived_at__isnull=True)
        return queryset

    def destroy(self, request, *args, **kwargs):
        document = self.get_object()
        if request.query_params.get('confirm') != 'true':
            return response.Response({'detail': 'Deletion requires confirm=true.'}, status=400)
        archive_document(document, actor=_actor(request))
        return response.Response(status=204)

    def perform_update(self, serializer):
        update_document(serializer, actor=_actor(self.request))

    def create(self, request, *args, **kwargs):
        document, updated, count = ingest_document(request.data, request.FILES.get('file'), actor=_actor(request))
        payload = self.get_serializer(document).data
        payload.update(indexed=bool(count), indexed_chunks=count, updated_existing=updated)
        return response.Response(payload, status=200 if updated else 201)

    @decorators.action(detail=False, methods=['get'])
    def search(self, request):
        query = request.query_params.get('q', '').strip()
        queryset = self.get_queryset()
        if not query:
            return response.Response(self.get_serializer(queryset[:50], many=True).data)

        retrieval = retrieve_runbooks(query, limit=50)
        matched_ids = []
        for hit in retrieval.get('results', []):
            document_id = hit.get('document_id')
            if document_id is not None and document_id not in matched_ids:
                matched_ids.append(document_id)

        if not matched_ids:
            return response.Response([])
        found = {row.pk: row for row in queryset.filter(pk__in=matched_ids)}
        ordered = [found[document_id] for document_id in matched_ids if document_id in found]
        return response.Response(self.get_serializer(ordered, many=True).data)


@decorators.api_view(['GET'])
def knowledge_health(request):
    from apps.mcp.models import get_setting
    host = get_setting('chroma_host', 'localhost')
    port = get_setting('chroma_port', '8001')
    collection = get_chroma_collection()
    if collection is None:
        return response.Response({'status': 'offline', 'host': host, 'port': port})
    try:
        count = collection.count()
    except Exception:
        return response.Response({'status': 'offline', 'host': host, 'port': port})
    return response.Response({'status': 'connected', 'host': host, 'port': port, 'count': count})
