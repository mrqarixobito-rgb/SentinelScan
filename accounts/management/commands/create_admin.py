"""Create or update the administrator from environment variables.

    python manage.py create_admin

Reads ADMIN_USERNAME, ADMIN_PASSWORD and ADMIN_EMAIL from the environment or .env file.
The password is applied only when the admin is first created. If the admin already exists the password is left alone
(so a password changed inside the app survives every deploy). To force the password back to ADMIN_PASSWORD, for example
after you forgot it, set ADMIN_RESET_PASSWORD=1 for one deploy, then remove it.
"""
import os

from django.contrib.auth import get_user_model
from django.core.management.base import BaseCommand, CommandError

from accounts.models import Profile


class Command(BaseCommand):
    help = "Create the admin account from ADMIN_* environment variables (ADMIN_RESET_PASSWORD=1 resets its password)."

    def handle(self, *args, **options):
        username = os.environ.get("ADMIN_USERNAME", "").strip()
        password = os.environ.get("ADMIN_PASSWORD", "")
        email = os.environ.get("ADMIN_EMAIL", "").strip()
        if not username or not password:
            raise CommandError("Set ADMIN_USERNAME and ADMIN_PASSWORD (see .env.example).")
        User = get_user_model()
        user, created = User.objects.get_or_create(username=username, defaults={"email": email})
        user.is_staff = user.is_superuser = True
        user.email = email or user.email
        reset = os.environ.get("ADMIN_RESET_PASSWORD", "").strip().lower() in ("1", "true", "yes")
        if created or reset:
            user.set_password(password)
        user.save()
        Profile.objects.update_or_create(user=user, defaults={"status": Profile.APPROVED})
        self.stdout.write(self.style.SUCCESS(f"Admin '{username}' {'created' if created else 'password reset' if reset else 'already exists, password unchanged'}."))
