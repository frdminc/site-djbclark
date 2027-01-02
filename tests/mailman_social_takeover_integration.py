"""Real Django + django-allauth flows for the Mailman social takeover (COD-139).

Not collected by `just test` (it needs Django and allauth); run it directly:

    uv run --no-project --with 'django-allauth[socialaccount]==65.16.1' \
      --with 'django>=4.2,<6' python tests/mailman_social_takeover_integration.py

It also runs under the Mailman web Python on vps-hub. It configures its own
throwaway settings: in-memory database, in-memory mail, dummy OAuth clients and
no production settings. When django_mailman3 is installed its signal receivers
are included, with every Mailman core call replaced by a mock.
"""

import ast
import importlib.util
import re
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import django
from django.conf import settings

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "nixos/vps-hub/mailman/social-login"))


def deployed(name):
    """The value mailman.nix assigns, so the tests run the deployed wiring."""
    found = re.search(
        rf"^    {name} = (.+)$", (ROOT / "nixos/vps-hub/mailman.nix").read_text(), re.M)
    return ast.literal_eval(found.group(1))


HAS_DM3 = importlib.util.find_spec("django_mailman3") is not None
PROVIDERS = ["google", "microsoft", "yahoo"]

settings.configure(
    SECRET_KEY="throwaway-test-key",
    DEBUG=False,
    ALLOWED_HOSTS=["testserver"],
    ROOT_URLCONF=__name__,
    SITE_ID=1,
    USE_TZ=True,
    DATABASES={"default": {"ENGINE": "django.db.backends.sqlite3", "NAME": ":memory:"}},
    EMAIL_BACKEND="django.core.mail.backends.locmem.EmailBackend",
    INSTALLED_APPS=[
        "django.contrib.auth",
        "django.contrib.contenttypes",
        "django.contrib.sessions",
        "django.contrib.sites",
        "django.contrib.messages",
        "allauth",
        "allauth.account",
        "allauth.socialaccount",
        *["allauth.socialaccount.providers." + name for name in PROVIDERS],
        *(["django_mailman3"] if HAS_DM3 else []),
    ],
    MIDDLEWARE=[
        "allauth.account.middleware.AccountMiddleware",
        "django.contrib.sessions.middleware.SessionMiddleware",
        "django.middleware.common.CommonMiddleware",
        "django.middleware.csrf.CsrfViewMiddleware",
        "django.contrib.auth.middleware.AuthenticationMiddleware",
        "django.contrib.messages.middleware.MessageMiddleware",
    ],
    TEMPLATES=[{
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "APP_DIRS": True,
        "OPTIONS": {"context_processors": [
            "django.template.context_processors.request",
            "django.contrib.auth.context_processors.auth",
            "django.contrib.messages.context_processors.messages",
        ]},
    }],
    AUTHENTICATION_BACKENDS=[
        "django.contrib.auth.backends.ModelBackend",
        "allauth.account.auth_backends.AuthenticationBackend",
    ],
    STATIC_URL="/static/",
    MAILMAN_REST_API_URL="http://127.0.0.1:9",
    MAILMAN_REST_API_USER="unused",
    MAILMAN_REST_API_PASS="unused",
    # The values mailman-web deploys.
    ACCOUNT_AUTHENTICATION_METHOD="username_email",
    ACCOUNT_EMAIL_REQUIRED=True,
    ACCOUNT_EMAIL_VERIFICATION="mandatory",
    ACCOUNT_UNIQUE_EMAIL=True,
    ACCOUNT_RATE_LIMITS=False,
    **{name: deployed(name) for name in (
        "SOCIALACCOUNT_LOGIN_ON_GET",
        "SOCIALACCOUNT_EMAIL_AUTHENTICATION",
        "SOCIALACCOUNT_EMAIL_AUTHENTICATION_AUTO_CONNECT",
        "SOCIALACCOUNT_ADAPTER",
    )},
    SOCIALACCOUNT_PROVIDERS={
        name: {"APPS": [{"client_id": "dummy", "secret": "dummy", "key": ""}]}
        for name in PROVIDERS
    },
)
django.setup()

from allauth.account.models import EmailAddress  # noqa: E402
from allauth.socialaccount.adapter import get_adapter  # noqa: E402
from allauth.socialaccount.helpers import complete_social_login  # noqa: E402
from allauth.socialaccount.models import SocialAccount, SocialToken  # noqa: E402
from django.contrib.auth import get_user_model  # noqa: E402
from django.core import mail  # noqa: E402
from django.core.management import call_command  # noqa: E402
from django.test import Client, TestCase  # noqa: E402
from django.test.utils import setup_test_environment  # noqa: E402
from django.urls import include, path  # noqa: E402

import maynardchess_social  # noqa: E402

maynardchess_social.connect()

EMAIL = "owner@example.org"


def provider_callback(request):
    """Stands in for the OAuth callback: everything after the token exchange."""
    p = request.POST
    provider = get_adapter().get_provider(request, p["provider"])
    if p["provider"] == "microsoft":
        data = {"id": p["uid"], "mail": p["email"], "userPrincipalName": p["email"],
                "mailNickname": "m", "givenName": "", "surname": ""}
    else:
        data = {"sub": p["uid"], "email": p["email"], "email_verified": True,
                "given_name": "", "family_name": ""}
    sociallogin = provider.sociallogin_from_response(request, data)
    sociallogin.state = {"process": p["process"], "next": "/done/"}
    return complete_social_login(request, sociallogin)


urlpatterns = [
    path("callback/", provider_callback),
    path("accounts/", include("allauth.urls")),
]


def social(client, provider, uid, email=EMAIL, process="login"):
    response = client.post("/callback/", {
        "provider": provider, "uid": uid, "email": email, "process": process})
    assert response.status_code in (200, 302), response.status_code
    return response


def signed_in(client):
    pk = client.session.get("_auth_user_id")
    return None if pk is None else int(pk)


def accounts(user):
    return sorted(SocialAccount.objects.filter(user=user).values_list("provider", "uid"))


def confirmation_path():
    for message in mail.outbox:
        found = re.search(r"/accounts/confirm-email/[^/\s]+/", message.body)
        if found:
            return found.group(0)
    raise AssertionError("no confirmation email was sent")


class TakeoverTest(TestCase):
    def setUp(self):
        mail.outbox = []
        self.core = mock.Mock()
        self.mm_user = mock.Mock()
        if HAS_DM3:
            for name, replacement in [
                ("add_address_to_mailman_user", self.core),
                ("get_mailman_user", mock.Mock(return_value=self.mm_user)),
                ("sync_email_addresses", mock.Mock()),
            ]:
                patcher = mock.patch("django_mailman3.signals." + name, replacement)
                patcher.start()
                self.addCleanup(patcher.stop)

    def only_user(self):
        self.assertEqual(get_user_model().objects.count(), 1)
        return get_user_model().objects.get()

    def microsoft_signup(self):
        attacker = Client()
        social(attacker, "microsoft", "ms-1")
        user = self.only_user()
        self.assertIsNone(signed_in(attacker))
        self.assertEqual(accounts(user), [("microsoft", "ms-1")])
        self.assertFalse(EmailAddress.objects.get(user=user).verified)
        return attacker, user

    def check_takeover(self, provider):
        attacker, user = self.microsoft_signup()
        link = confirmation_path()
        stale = SocialAccount.objects.get(user=user)
        SocialToken.objects.create(account=stale, token="t")

        owner = Client()
        with self.assertLogs("maynardchess_social", "WARNING") as logs:
            social(owner, provider, "owner-1")

        self.assertEqual(signed_in(owner), user.pk)
        self.assertEqual(accounts(user), [(provider, "owner-1")])
        self.assertTrue(EmailAddress.objects.get(user=user).verified)
        self.assertEqual(SocialToken.objects.count(), 0)
        line = "\n".join(logs.output)
        self.assertIn(f"user_id={user.pk} socialaccount_ids={stale.pk}", line)
        self.assertNotIn("@", line)
        if HAS_DM3:
            self.core.assert_any_call(mock.ANY, EMAIL)

        # The pending Microsoft session cannot finish, even with the old link.
        attacker.get(link)
        attacker.post(link)
        self.assertIsNone(signed_in(attacker))

        # Nor can the same Microsoft identity sign in afresh.
        for client in (attacker, Client()):
            social(client, "microsoft", "ms-1")
            self.assertIsNone(signed_in(client))
        self.assertEqual(self.only_user().pk, user.pk)
        self.assertEqual(accounts(user), [(provider, "owner-1")])

    def test_yahoo_takeover_removes_unconfirmed_microsoft(self):
        self.check_takeover("yahoo")

    def test_google_takeover_removes_unconfirmed_microsoft(self):
        self.check_takeover("google")

    def test_verified_user_then_microsoft_is_not_linked(self):
        for provider in ("yahoo", "google"):
            with self.subTest(provider=provider):
                email = f"{provider}@example.org"
                owner = Client()
                social(owner, provider, "owner-" + provider, email)
                user = get_user_model().objects.get(pk=signed_in(owner))
                password = user.password
                other = Client()
                social(other, "microsoft", "ms-" + provider, email)
                self.assertIsNone(signed_in(other))
                self.assertEqual(accounts(user), [(provider, "owner-" + provider)])
                user.refresh_from_db()
                self.assertEqual(user.password, password)
        self.assertEqual(get_user_model().objects.count(), 2)

    def test_existing_google_user_is_untouched(self):
        first = Client()
        social(first, "google", "g-1")
        user = self.only_user()
        password = get_user_model().objects.get(pk=user.pk).password
        again = Client()
        with mock.patch.object(maynardchess_social.logger, "warning") as warning:
            social(again, "google", "g-1")
        warning.assert_not_called()
        self.assertEqual(signed_in(again), user.pk)
        self.assertEqual(accounts(user), [("google", "g-1")])
        user.refresh_from_db()
        self.assertEqual(user.password, password)

    def test_self_confirmed_microsoft_is_kept(self):
        client, user = self.microsoft_signup()
        link = confirmation_path()
        client.post(link)
        self.assertTrue(EmailAddress.objects.get(user=user).verified)
        again = Client()
        social(again, "microsoft", "ms-1")
        self.assertEqual(signed_in(again), user.pk)
        google = Client()
        social(google, "google", "g-1")
        self.assertEqual(signed_in(google), user.pk)
        self.assertEqual(accounts(user), [("google", "g-1"), ("microsoft", "ms-1")])

    def test_microsoft_connected_while_signed_in_is_kept(self):
        client = Client()
        social(client, "google", "g-1")
        user = self.only_user()
        social(client, "microsoft", "ms-1", "other@example.org", process="connect")
        both = [("google", "g-1"), ("microsoft", "ms-1")]
        self.assertEqual(accounts(user), both)
        # Both identities still sign in, whatever their email.
        for provider, uid in (("google", "g-1"), ("microsoft", "ms-1")):
            again = Client()
            social(again, provider, uid)
            self.assertEqual(signed_in(again), user.pk)
        # Yahoo with the same verified address links too.
        yahoo = Client()
        social(yahoo, "yahoo", "y-1")
        self.assertEqual(signed_in(yahoo), user.pk)
        self.assertEqual(accounts(user), both + [("yahoo", "y-1")])

    def verified_user_claiming(self):
        """A signed-in, verified user who adds an address and never confirms it."""
        client = Client()
        social(client, "google", "g-a", "a@example.org")
        user = self.only_user()
        client.post("/accounts/email/", {"action_add": "", "email": EMAIL})
        self.assertFalse(EmailAddress.objects.get(user=user, email=EMAIL).verified)
        return client, user

    def check_owner_gets_own_account(self, provider, client, user):
        link = confirmation_path()
        before = accounts(user)
        password = get_user_model().objects.get(pk=user.pk).password
        owner = Client()
        with self.assertLogs("maynardchess_social", "WARNING") as logs:
            social(owner, provider, "owner-1")

        self.assertIsNotNone(signed_in(owner))
        self.assertNotEqual(signed_in(owner), user.pk)
        own = get_user_model().objects.get(pk=signed_in(owner))
        self.assertEqual(accounts(own), [(provider, "owner-1")])
        self.assertTrue(EmailAddress.objects.get(user=own, email=EMAIL).verified)
        self.assertEqual(accounts(user), before)
        self.assertFalse(
            EmailAddress.objects.filter(user=user, email=EMAIL).exists())
        user.refresh_from_db()
        self.assertEqual(user.password, password)
        self.assertNotEqual(user.email, EMAIL)
        self.assertEqual(signed_in(client), user.pk)
        self.assertNotIn("@", "\n".join(logs.output))
        if HAS_DM3:
            self.mm_user.addresses.remove.assert_any_call(EMAIL)

        # The old confirmation link no longer does anything.
        Client().post(link)
        self.assertEqual(EmailAddress.objects.get(email=EMAIL).user_id, own.pk)

    def test_google_owner_is_not_signed_in_to_the_claiming_account(self):
        self.check_owner_gets_own_account("google", *self.verified_user_claiming())

    def test_yahoo_owner_is_not_signed_in_to_the_claiming_account(self):
        self.check_owner_gets_own_account("yahoo", *self.verified_user_claiming())

    def test_claim_held_in_the_user_email_field_is_released(self):
        client, user = self.verified_user_claiming()
        get_user_model().objects.filter(pk=user.pk).update(email=EMAIL)
        self.check_owner_gets_own_account("google", client, user)

    def test_claim_is_released_before_a_pending_signup_is_taken_over(self):
        _, user = self.verified_user_claiming()
        pending = get_user_model().objects.create_user("pending", "", "Xk29-throwaway")
        EmailAddress.objects.create(user=pending, email=EMAIL)
        owner = Client()
        social(owner, "google", "owner-1")
        self.assertEqual(signed_in(owner), pending.pk)
        self.assertFalse(
            EmailAddress.objects.filter(user=user, email=EMAIL).exists())

    def test_core_failure_keeps_the_claim_and_signs_nobody_in(self):
        if not HAS_DM3:
            self.skipTest("needs django_mailman3")
        _, user = self.verified_user_claiming()
        self.mm_user.addresses.remove.side_effect = RuntimeError
        owner = Client()
        with self.assertRaises(RuntimeError):
            social(owner, "google", "owner-1")
        self.assertIsNone(signed_in(owner))
        self.assertTrue(
            EmailAddress.objects.filter(user=user, email=EMAIL).exists())

    def test_confirmed_address_still_links(self):
        client, user = self.verified_user_claiming()
        client.post(confirmation_path())
        self.assertTrue(EmailAddress.objects.get(email=EMAIL).verified)
        for provider in ("google", "yahoo"):
            owner = Client()
            social(owner, provider, "owner-1")
            self.assertEqual(signed_in(owner), user.pk)

    def test_explicit_connect_does_not_touch_the_claiming_account(self):
        _, user = self.verified_user_claiming()
        other = Client()
        social(other, "google", "g-b", "b@example.org")
        own = get_user_model().objects.get(pk=signed_in(other))
        social(other, "yahoo", "y-b", process="connect")
        self.assertEqual(signed_in(other), own.pk)
        self.assertEqual(accounts(own), [("google", "g-b"), ("yahoo", "y-b")])
        self.assertEqual(accounts(user), [("google", "g-a")])
        self.assertFalse(EmailAddress.objects.get(user=user, email=EMAIL).verified)

    def test_takeover_drops_unconfirmed_password(self):
        user = get_user_model().objects.create_user("squatter", EMAIL, "Xk29-throwaway")
        EmailAddress.objects.create(user=user, email=EMAIL, primary=True)
        social(Client(), "google", "g-1")
        user.refresh_from_db()
        self.assertFalse(user.has_usable_password())

    def test_failure_rolls_back_the_removal(self):
        _, user = self.microsoft_signup()
        sociallogin = SimpleNamespace(user=user, _did_authenticate_by_email=EMAIL)
        with mock.patch.object(EmailAddress, "save", side_effect=RuntimeError):
            with self.assertRaises(RuntimeError):
                maynardchess_social.verify_local_email(None, None, sociallogin)
        self.assertEqual(accounts(user), [("microsoft", "ms-1")])
        self.assertFalse(EmailAddress.objects.get(user=user).verified)


if __name__ == "__main__":
    setup_test_environment()
    call_command("migrate", run_syncdb=True, verbosity=0)
    unittest.main(verbosity=2)
