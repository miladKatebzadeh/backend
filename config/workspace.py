"""Bind a hosted data plane to a single account. Local installations opt out."""
import os
import re
from secrets import compare_digest

from django.http import JsonResponse

from apps.mcp.models import SystemSetting


class RuntimeBoundary:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        workspace = os.getenv('OPSHUB_WORKSPACE_ID', '')
        claimed = request.headers.get('X-OpsHub-Workspace', '')
        if not workspace and not claimed:
            return self.get_response(request)
        secret = os.getenv('OPSHUB_API_KEY', '')
        supplied = request.headers.get('X-API-Key', '')
        if not (re.fullmatch(r'[a-f0-9]{32}', workspace) and claimed == workspace and secret
                and compare_digest(secret.encode(), supplied.encode())):
            return JsonResponse({'detail': 'Workspace credential required.'}, status=403)
        binding, _ = SystemSetting.objects.get_or_create(key='hosted_workspace_binding', defaults={'value': workspace})
        if binding.value != workspace:
            return JsonResponse({'detail': 'Runtime database belongs to another workspace.'}, status=409)
        response = self.get_response(request)
        response['X-OpsHub-Workspace'] = workspace
        return response
