from django.urls import path
from django.contrib.auth.views import LoginView, LogoutView

from . import views

app_name = 'dashboard'
urlpatterns = [
    path('', views.index, name='index'),
    path('telemetry/', views.telemetry, name='telemetry'),
    path('incidents/', views.incidents, name='incidents'),
    path('incidents/<int:pk>/', views.incident_detail, name='incident_detail'),
    path('login/', views.ui_enabled(LoginView.as_view(template_name='dashboard/login.html')), name='login'),
    path('logout/', views.ui_enabled(LogoutView.as_view()), name='logout'),
]
