import time
from io import StringIO

from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.core.management import call_command
from django.test import TestCase, override_settings
from django.urls import reverse

from accounts import mfa
from accounts.models import Profile

User = get_user_model()
PW = "Str0ng!Pass-99"


def now_code(secret, offset=0):
    return mfa._code_for(secret, int(time.time() // mfa.STEP_SECONDS) + offset)


def make(name, superuser=False, with_mfa=False):
    u = User.objects.create_user(name, f"{name}@example.com", PW, is_superuser=superuser, is_staff=superuser)
    p = Profile.objects.create(user=u, status=Profile.APPROVED)
    codes = []
    if with_mfa:
        secret = mfa.new_secret()
        codes, hashes = mfa.new_recovery_codes()
        p.set_secret(secret)
        p.mfa_enabled, p.recovery_hashes = True, hashes
        p.save()
    return u, codes


@override_settings(REQUIRE_ADMIN_MFA=False)
class MfaLoginTests(TestCase):
    def setUp(self):
        cache.clear()

    def _password_step(self, name):
        return self.client.post(reverse("accounts:login"), {"username": name, "password": PW})

    def test_password_alone_does_not_sign_in_when_mfa_is_on(self):
        make("sam", with_mfa=True)
        r = self._password_step("sam")
        self.assertRedirects(r, reverse("accounts:mfa_verify"))
        self.assertNotIn("_auth_user_id", self.client.session)
        self.assertEqual(self.client.get(reverse("scans:dashboard")).status_code, 302)

    def test_valid_code_signs_in_and_replay_is_rejected(self):
        u, _ = make("sam", with_mfa=True)
        secret = u.profile.secret
        self._password_step("sam")
        r = self.client.post(reverse("accounts:mfa_verify"), {"code": now_code(secret)})
        self.assertRedirects(r, reverse("scans:dashboard"), fetch_redirect_response=False)
        self.assertIn("_auth_user_id", self.client.session)
        self.client.logout()
        self._password_step("sam")
        again = self.client.post(reverse("accounts:mfa_verify"), {"code": now_code(secret)})
        self.assertContains(again, "not valid")
        self.assertNotIn("_auth_user_id", self.client.session)

    def test_wrong_code_then_lockout(self):
        make("sam", with_mfa=True)
        self._password_step("sam")
        for _ in range(5):
            self.client.post(reverse("accounts:mfa_verify"), {"code": "000000"})
        r = self.client.post(reverse("accounts:mfa_verify"), {"code": "000000"})
        self.assertContains(r, "Too many wrong codes")

    def test_recovery_code_works_once(self):
        u, codes = make("sam", with_mfa=True)
        self._password_step("sam")
        self.client.post(reverse("accounts:mfa_verify"), {"code": codes[0]})
        self.assertIn("_auth_user_id", self.client.session)
        self.client.logout()
        self._password_step("sam")
        r = self.client.post(reverse("accounts:mfa_verify"), {"code": codes[0]})
        self.assertContains(r, "not valid")
        u.profile.refresh_from_db()
        self.assertEqual(len(u.profile.recovery_hashes), len(codes) - 1)

    def test_verify_page_without_password_step_redirects_to_login(self):
        self.assertRedirects(self.client.get(reverse("accounts:mfa_verify")), reverse("accounts:login"))

    def test_totp_matches_rfc6238_vector(self):
        # RFC 6238 appendix B, SHA1, secret "12345678901234567890", T=59 -> 94287082 (last 6 digits 287082).
        import base64
        secret = base64.b32encode(b"12345678901234567890").decode()
        self.assertEqual(mfa._code_for(secret, 59 // 30), "287082")


@override_settings(REQUIRE_ADMIN_MFA=False)
class MfaSecurityPageTests(TestCase):
    def setUp(self):
        cache.clear()
        self.u, _ = make("dev")
        self.client.force_login(self.u)

    def test_enrol_flow_shows_qr_and_recovery_codes(self):
        self.client.post(reverse("accounts:security"), {"action": "start"})
        page = self.client.get(reverse("accounts:security"))
        self.assertContains(page, "<svg")
        secret = self.client.session["mfa_setup_secret"]
        self.client.post(reverse("accounts:security"), {"action": "confirm", "code": now_code(secret)})
        self.u.profile.refresh_from_db()
        self.assertTrue(self.u.profile.mfa_enabled)
        self.assertEqual(len(self.u.profile.recovery_hashes), mfa.RECOVERY_COUNT)
        self.assertEqual(self.u.profile.secret, secret)
        self.assertNotIn(secret, self.u.profile.__dict__.get("totp_secret", ""))  # stored encrypted, not plain

    def test_wrong_confirmation_code_does_not_enable(self):
        self.client.post(reverse("accounts:security"), {"action": "start"})
        self.client.post(reverse("accounts:security"), {"action": "confirm", "code": "123456"})
        self.u.profile.refresh_from_db()
        self.assertFalse(self.u.profile.mfa_enabled)

    def test_disable_needs_password_and_code(self):
        u, _ = make("sec", with_mfa=True)
        self.client.force_login(u)
        self.client.post(reverse("accounts:security"), {"action": "disable", "password": "bad", "code": now_code(u.profile.secret)})
        u.profile.refresh_from_db()
        self.assertTrue(u.profile.mfa_enabled)
        self.client.post(reverse("accounts:security"), {"action": "disable", "password": PW, "code": now_code(u.profile.secret)})
        u.profile.refresh_from_db()
        self.assertFalse(u.profile.mfa_enabled)


class AdminMfaEnforcementTests(TestCase):
    def setUp(self):
        cache.clear()
        self.admin, _ = make("boss", superuser=True)

    @override_settings(REQUIRE_ADMIN_MFA=True)
    def test_admin_without_mfa_is_sent_to_security_page(self):
        self.client.force_login(self.admin)
        r = self.client.get(reverse("panel:overview"))
        self.assertRedirects(r, reverse("accounts:security"), fetch_redirect_response=False)
        self.assertEqual(self.client.get(reverse("accounts:security")).status_code, 200)

    @override_settings(REQUIRE_ADMIN_MFA=True)
    def test_admin_with_mfa_reaches_panel(self):
        admin, _ = make("boss2", superuser=True, with_mfa=True)
        self.client.force_login(admin)
        self.assertEqual(self.client.get(reverse("panel:overview")).status_code, 200)

    @override_settings(REQUIRE_ADMIN_MFA=True)
    def test_django_admin_login_cannot_bypass(self):
        r = self.client.get("/django-admin/login/")
        self.assertEqual(r.status_code, 302)
        self.assertIn(reverse("accounts:login"), r["Location"])

    @override_settings(REQUIRE_ADMIN_MFA=True)
    def test_admin_resets_user_mfa_from_panel(self):
        admin, _ = make("boss3", superuser=True, with_mfa=True)
        user, _ = make("locked", with_mfa=True)
        self.client.force_login(admin)
        self.client.post(reverse("panel:reset_mfa", args=[user.pk]))
        user.profile.refresh_from_db()
        self.assertFalse(user.profile.mfa_enabled)

    def test_reset_mfa_command(self):
        user, _ = make("cmd", with_mfa=True)
        out = StringIO()
        call_command("reset_mfa", "cmd", stdout=out)
        user.profile.refresh_from_db()
        self.assertFalse(user.profile.mfa_enabled)


class HomePageTests(TestCase):
    def test_home_is_public_and_logo_links_to_it(self):
        r = self.client.get(reverse("home"))
        self.assertEqual(r.status_code, 200)
        self.assertContains(r, 'href="/"')
        self.assertContains(self.client.get(reverse("accounts:login")), 'href="/"')


@override_settings(ADMIN_WHATSAPP="923001234567")
class WhatsAppApprovalTests(TestCase):
    def test_register_shows_whatsapp_button_with_username(self):
        r = self.client.post(reverse("accounts:register"), {"username": "newdev", "email": "n@example.com", "organization": "Acme",
                                                           "password": PW, "password2": PW}, follow=True)
        self.assertContains(r, "https://wa.me/923001234567?text=")
        self.assertContains(r, "Username%3A%20newdev")

    def test_pending_login_shows_button(self):
        u, _ = make("wait")
        u.profile.status = Profile.PENDING
        u.profile.save()
        r = self.client.post(reverse("accounts:login"), {"username": "wait", "password": PW})
        self.assertContains(r, "Username%3A%20wait")

    @override_settings(ADMIN_WHATSAPP="")
    def test_no_button_without_number(self):
        r = self.client.get(reverse("accounts:login"))
        self.assertNotContains(r, "wa.me")


class CreateUsersCommandTests(TestCase):
    def test_creates_approved_users_who_can_sign_in_and_skips_existing(self):
        call_command("create_users", "mukhlis", "Zubair", "--password", "Abc@123456", stdout=StringIO())
        for n in ("mukhlis", "zubair"):
            u = User.objects.get(username=n)
            self.assertEqual(u.profile.status, Profile.APPROVED)
            self.assertTrue(u.check_password("Abc@123456"))
            self.assertNotEqual(u.password, "Abc@123456")
        out = StringIO()
        call_command("create_users", "mukhlis", "--password", "Other@123456", stdout=out)
        self.assertIn("skipped", out.getvalue())
        self.assertTrue(User.objects.get(username="mukhlis").check_password("Abc@123456"))


@override_settings(REQUIRE_ADMIN_MFA=False, ADMIN_WHATSAPP="923001234567")
class ForgotPasswordTests(TestCase):
    def setUp(self):
        cache.clear()

    def test_login_page_links_to_forgot_page(self):
        self.assertContains(self.client.get(reverse("accounts:login")), reverse("accounts:forgot"))

    def test_forgot_gives_whatsapp_button_with_username(self):
        r = self.client.post(reverse("accounts:forgot"), {"username": "arfeel"})
        self.assertContains(r, "https://wa.me/923001234567?text=")
        self.assertContains(r, "Forgot%20my%20password")
        self.assertContains(r, "Username%3A%20arfeel")

    def test_forgot_does_not_reveal_whether_the_account_exists(self):
        make("real")
        a = self.client.post(reverse("accounts:forgot"), {"username": "real"})
        b = self.client.post(reverse("accounts:forgot"), {"username": "ghost"})
        self.assertEqual(a.status_code, b.status_code)
        self.assertContains(b, "wa.me")

    @override_settings(ADMIN_WHATSAPP="")
    def test_forgot_without_number_shows_message(self):
        self.assertContains(self.client.post(reverse("accounts:forgot"), {"username": "x"}), "not set up yet")


@override_settings(REQUIRE_ADMIN_MFA=False)
class PasswordChangeTests(TestCase):
    def setUp(self):
        cache.clear()
        self.u, _ = make("dev")
        self.client.force_login(self.u)

    def post(self, **kw):
        data = {"current": PW, "new": "N3w!Strong-Pass-77", "again": "N3w!Strong-Pass-77"}
        data.update(kw)
        return self.client.post(reverse("accounts:password"), data)

    def test_change_password_keeps_user_signed_in(self):
        r = self.post()
        self.assertEqual(r.status_code, 302)
        self.u.refresh_from_db()
        self.assertTrue(self.u.check_password("N3w!Strong-Pass-77"))
        self.assertEqual(self.client.get(reverse("scans:dashboard")).status_code, 200)

    def test_wrong_current_mismatch_and_weak_are_rejected(self):
        self.assertContains(self.post(current="nope"), "current password is not correct")
        self.assertContains(self.post(again="different"), "do not match")
        self.assertContains(self.post(new="12345678", again="12345678"), "password")
        self.u.refresh_from_db()
        self.assertTrue(self.u.check_password(PW))

    def test_lockout_after_five_wrong_current_passwords(self):
        for _ in range(5):
            self.post(current="nope")
        self.assertContains(self.post(), "Too many wrong attempts")

    def test_must_change_flag_blocks_other_pages_until_changed(self):
        self.u.profile.must_change_password = True
        self.u.profile.save()
        r = self.client.get(reverse("scans:dashboard"))
        self.assertRedirects(r, reverse("accounts:password"), fetch_redirect_response=False)
        self.assertEqual(self.client.get(reverse("accounts:password")).status_code, 200)
        self.post()
        self.u.profile.refresh_from_db()
        self.assertFalse(self.u.profile.must_change_password)
        self.assertEqual(self.client.get(reverse("scans:dashboard")).status_code, 200)


@override_settings(REQUIRE_ADMIN_MFA=False)
class AdminResetPasswordTests(TestCase):
    def setUp(self):
        cache.clear()
        self.admin, _ = make("boss", superuser=True)
        self.user, _ = make("forgetful")
        self.client.force_login(self.admin)

    def test_admin_reset_gives_one_time_temp_password_that_works_once(self):
        r = self.client.post(reverse("panel:reset_password", args=[self.user.pk]))
        self.assertEqual(r.status_code, 200)
        self.assertIn("no-store", r["Cache-Control"])
        temp = r.context["temp_password"]
        self.assertEqual(len(temp), 12)
        self.user.refresh_from_db()
        self.assertFalse(self.user.check_password(PW))
        self.assertTrue(self.user.check_password(temp))
        self.assertTrue(self.user.profile.must_change_password)
        self.assertNotEqual(self.user.password, temp)  # stored as a hash
        # the page is not showing it again later
        again = self.client.get(reverse("panel:user", args=[self.user.pk]))
        self.assertNotContains(again, temp)

    def test_user_signs_in_with_temp_password_and_is_forced_to_change_it(self):
        temp = self.client.post(reverse("panel:reset_password", args=[self.user.pk])).context["temp_password"]
        self.client.logout()
        r = self.client.post(reverse("accounts:login"), {"username": "forgetful", "password": temp})
        self.assertEqual(r.status_code, 302)
        self.assertRedirects(self.client.get(reverse("scans:dashboard")), reverse("accounts:password"), fetch_redirect_response=False)

    def test_reset_signs_the_user_out_of_old_sessions(self):
        from django.test import Client
        other = Client()
        other.force_login(self.user)
        self.assertEqual(other.get(reverse("scans:dashboard")).status_code, 200)
        self.client.post(reverse("panel:reset_password", args=[self.user.pk]))
        self.assertEqual(other.get(reverse("scans:dashboard")).status_code, 302)

    def test_only_admin_can_reset_and_never_another_admin(self):
        other_admin, _ = make("boss2", superuser=True)
        self.assertEqual(self.client.post(reverse("panel:reset_password", args=[other_admin.pk])).status_code, 404)
        self.client.force_login(self.user)
        self.assertEqual(self.client.post(reverse("panel:reset_password", args=[self.user.pk])).status_code, 403)

    def test_get_is_not_allowed(self):
        self.assertEqual(self.client.get(reverse("panel:reset_password", args=[self.user.pk])).status_code, 405)


class CreateCommandsPasswordTests(TestCase):
    def test_create_users_marks_new_users_must_change(self):
        call_command("create_users", "mukhlis", "--password", "Abc@123456", stdout=StringIO())
        self.assertTrue(User.objects.get(username="mukhlis").profile.must_change_password)

    def test_create_admin_keeps_changed_password_unless_reset_flag(self):
        from unittest import mock
        env = {"ADMIN_USERNAME": "root1", "ADMIN_PASSWORD": "First!Pass-123", "ADMIN_EMAIL": "r@example.com"}
        with mock.patch.dict("os.environ", env):
            call_command("create_admin", stdout=StringIO())
            u = User.objects.get(username="root1")
            u.set_password("Changed!Pass-456")
            u.save()
            call_command("create_admin", stdout=StringIO())
            u.refresh_from_db()
            self.assertTrue(u.check_password("Changed!Pass-456"))
        with mock.patch.dict("os.environ", {**env, "ADMIN_RESET_PASSWORD": "1"}):
            call_command("create_admin", stdout=StringIO())
            u.refresh_from_db()
            self.assertTrue(u.check_password("First!Pass-123"))
