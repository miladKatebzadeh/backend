import os
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.contrib.auth.models import Permission
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import Client, TestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from apps.audit.models import AuditEvent
from apps.incidents.models import Incident, IncidentEvent
from apps.knowledge.models import KnowledgeCollection, KnowledgeDocument
from apps.knowledge.retrieval import retrieve_runbooks


@override_settings(OPSHUB_DJANGO_UI_ENABLED=True)
class MigrationPhaseTwoTests(TestCase):
    def setUp(self):
        env = patch.dict(os.environ, {'OPSHUB_WORKSPACE_ID': '', 'OPSHUB_API_KEY': ''})
        env.start()
        self.addCleanup(env.stop)
        chroma = patch('apps.knowledge.document_service.get_chroma_collection', return_value=None)
        chroma.start()
        self.addCleanup(chroma.stop)
        self.operator = get_user_model().objects.create_user('operator', is_staff=True)
        self.operator.user_permissions.add(*Permission.objects.filter(codename__in=[
            'change_incident', 'add_knowledgedocument', 'change_knowledgedocument',
            'delete_knowledgedocument', 'add_knowledgecollection', 'change_knowledgecollection',
        ]))
        self.client.force_login(self.operator)
        self.collection = KnowledgeCollection.objects.create(name='runbooks')
        now = timezone.now()
        self.incident = Incident.objects.create(fingerprint='phase2', source='docker', resource='worker',
            title='Worker stopped', first_seen=now, last_seen=now)

    def test_handoff_records_authenticated_actor(self):
        path = reverse('dashboard:incident_handoff', args=[self.incident.pk])
        response = self.client.post(path, {'take_ownership': 'on', 'status': 'investigating',
            'note': 'Checking worker', 'actor': 'spoofed'})
        self.assertEqual(response.status_code, 302)
        self.incident.refresh_from_db()
        self.assertEqual(self.incident.owner, 'operator')
        self.assertEqual(self.incident.status, 'investigating')
        self.assertEqual(set(IncidentEvent.objects.filter(incident=self.incident).values_list('actor', flat=True)), {'operator'})

    def test_handoff_rejects_resolution_and_resolved_incident(self):
        path = reverse('dashboard:incident_handoff', args=[self.incident.pk])
        self.assertEqual(self.client.post(path, {'status': 'resolved'}).status_code, 400)
        self.incident.status = 'resolved'
        self.incident.save()
        self.assertEqual(self.client.post(path, {'note': 'late'}).status_code, 409)
        self.assertFalse(self.incident.events.exists())

    def test_read_only_staff_cannot_write(self):
        viewer = get_user_model().objects.create_user('viewer', is_staff=True)
        self.client.force_login(viewer)
        self.assertEqual(self.client.get(reverse('dashboard:knowledge')).status_code, 200)
        self.assertEqual(self.client.post(reverse('dashboard:incident_handoff', args=[self.incident.pk]), {'note': 'x'}).status_code, 403)
        self.assertEqual(self.client.post(reverse('dashboard:document_create'), {'content': 'text'}).status_code, 403)

    def test_document_create_edit_search_archive(self):
        path = reverse('dashboard:document_create')
        response = self.client.post(path, {'collection': self.collection.pk, 'title': 'Worker recovery',
            'content': 'Inspect worker logs', 'source': 'Operations'})
        self.assertEqual(response.status_code, 302)
        doc = KnowledgeDocument.objects.get()
        self.assertEqual(doc.collection, self.collection)
        self.assertEqual(doc.metadata['source'], 'Operations')
        self.assertTrue(AuditEvent.objects.filter(actor='operator', action='create', resource_id=str(doc.pk)).exists())
        self.assertContains(self.client.get(reverse('dashboard:knowledge'), {'q': 'worker'}), 'Worker recovery')
        edit = reverse('dashboard:document_edit', args=[doc.pk])
        self.assertEqual(self.client.post(edit, {'title': 'Updated runbook', 'content': '<script>alert(1)</script>',
            'source': 'Ops'}).status_code, 302)
        detail = self.client.get(reverse('dashboard:document_detail', args=[doc.pk]))
        self.assertContains(detail, '&lt;script&gt;alert(1)&lt;/script&gt;')
        archive = reverse('dashboard:document_archive', args=[doc.pk])
        self.assertEqual(self.client.get(archive).status_code, 405)
        self.assertEqual(self.client.post(archive).status_code, 400)
        self.assertEqual(self.client.post(archive, {'confirm': 'yes'}).status_code, 302)
        doc.refresh_from_db()
        self.assertIsNotNone(doc.archived_at)
        self.assertEqual(self.client.get(reverse('dashboard:document_detail', args=[doc.pk])).status_code, 404)

    def test_upload_and_deduplicate(self):
        path = reverse('dashboard:document_create')
        for _ in range(2):
            upload = SimpleUploadedFile('recovery.md', b'# Worker recovery\nInspect logs.')
            response = self.client.post(path, {'collection': self.collection.pk, 'file': upload})
            self.assertEqual(response.status_code, 302)
        self.assertEqual(KnowledgeDocument.objects.count(), 1)

    def test_collection_create_and_edit(self):
        self.assertEqual(self.client.post(reverse('dashboard:collection_create'), {'name': 'new-runbooks', 'description': 'New'}).status_code, 302)
        row = KnowledgeCollection.objects.get(name='new-runbooks')
        self.assertEqual(self.client.post(reverse('dashboard:collection_edit', args=[row.pk]), {'name': 'new-runbooks', 'description': 'Updated'}).status_code, 302)
        row.refresh_from_db()
        self.assertEqual(row.description, 'Updated')

    def test_csrf_required_for_write(self):
        client = Client(enforce_csrf_checks=True)
        client.force_login(self.operator)
        self.assertEqual(client.post(reverse('dashboard:document_create'), {'content': 'test'}).status_code, 403)

    def test_archived_vector_cannot_reenter_retrieval(self):
        doc = KnowledgeDocument.objects.create(collection=self.collection, external_id='archived',
            title='Worker recovery', content='Inspect worker logs', archived_at=timezone.now())
        candidate = {'document_id': doc.pk, 'chunk': 0, '_id': 'archived:0', 'title': 'Worker recovery',
            'text': 'Inspect worker logs', 'retrieval_source': 'chroma', 'distance': 0.1}
        with patch('apps.knowledge.retrieval.get_chroma_collection', return_value=object()), patch(
            'apps.knowledge.retrieval._chroma_candidates', return_value=[candidate]):
            self.assertEqual(retrieve_runbooks('worker recovery')['results'], [])
