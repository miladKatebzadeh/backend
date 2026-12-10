import os
import time

from django.conf import settings
from django.core.management.base import BaseCommand, CommandError
from django.db import close_old_connections

from apps.dashboard.diagnostic_jobs import process_one
from apps.mcp.diagnostics import warmup_laya


class Command(BaseCommand):
    help = 'Run the local Django console diagnostic queue as an independent worker.'

    def add_arguments(self, parser):
        parser.add_argument('--once', action='store_true')

    def handle(self, *args, **options):
        if not settings.OPSHUB_DJANGO_UI_ENABLED or os.getenv('OPSHUB_WORKSPACE_ID'):
            raise CommandError('The local Django UI is not enabled for this runtime.')
        warmup_laya()
        try:
            while True:
                close_old_connections()
                worked = process_one()
                close_old_connections()
                if options['once']:
                    return
                if not worked:
                    time.sleep(2)
        except KeyboardInterrupt:
            self.stdout.write('Diagnostic worker stopped.')
