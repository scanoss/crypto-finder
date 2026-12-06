import hashlib

from django.core.management.base import BaseCommand


class Command(BaseCommand):
    def handle(self, *args, **options):
        return hashlib.blake2s(b"django command").hexdigest()
