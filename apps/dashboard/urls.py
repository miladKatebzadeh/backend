from django.urls import path
from django.contrib.auth.views import LoginView, LogoutView

from . import views, knowledge_views, ai_views, tool_views, settings_views

app_name = 'dashboard'
urlpatterns = [
    path('', views.index, name='index'),
    path('telemetry/', views.telemetry, name='telemetry'),
    path('incidents/', views.incidents, name='incidents'),
    path('incidents/<int:pk>/', views.incident_detail, name='incident_detail'),
    path('incidents/<int:pk>/handoff/', views.incident_handoff, name='incident_handoff'),
    path('knowledge/', knowledge_views.knowledge, name='knowledge'),
    path('knowledge/new/', knowledge_views.document_create, name='document_create'),
    path('knowledge/documents/<int:pk>/', knowledge_views.document_detail, name='document_detail'),
    path('knowledge/documents/<int:pk>/edit/', knowledge_views.document_edit, name='document_edit'),
    path('knowledge/documents/<int:pk>/archive/', knowledge_views.document_archive, name='document_archive'),
    path('knowledge/collections/new/', knowledge_views.collection_form, name='collection_create'),
    path('knowledge/collections/<int:pk>/edit/', knowledge_views.collection_form, name='collection_edit'),
    path('ai/', ai_views.ai_lab, name='ai_lab'),
    path('ai/incident/<int:incident_id>/', ai_views.ai_lab, name='incident_ai'),
    path('ai/follow-up/<int:parent_id>/', ai_views.ai_lab, name='ai_follow_up'),
    path('ai/jobs/<int:pk>/', ai_views.diagnostic_detail, name='diagnostic_detail'),
    path('tools/', tool_views.tools, name='tools'),
    path('tools/new/', tool_views.tool_form, name='tool_create'),
    path('tools/<int:pk>/', tool_views.tool_detail, name='tool_detail'),
    path('tools/<int:pk>/edit/', tool_views.tool_form, name='tool_edit'),
    path('tools/<int:pk>/archive/', tool_views.tool_archive, name='tool_archive'),
    path('settings/', settings_views.settings_page, name='settings'),
    path('settings/probe/', settings_views.settings_probe, name='settings_probe'),
    path('settings/disable-remediation/', settings_views.disable_remediation, name='disable_remediation'),
    path('login/', views.ui_enabled(LoginView.as_view(template_name='dashboard/login.html')), name='login'),
    path('logout/', views.ui_enabled(LogoutView.as_view()), name='logout'),
]
