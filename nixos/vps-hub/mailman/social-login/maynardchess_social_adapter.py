"""Which accounts a provider-verified email may sign in to (COD-139).

Named by SOCIALACCOUNT_ADAPTER in ../../mailman.nix. Kept apart from
maynardchess_social, which settings import before the app registry is ready.

A signed-in user can add someone else's address to their account and never
confirm it. allauth matches sign-ins by email against unconfirmed addresses
too, so the owner of that address would be signed in to that user's account.
"""

import logging

from allauth.account.models import EmailAddress
from allauth.account.signals import email_removed
from allauth.account.utils import filter_users_by_email, user_email
from allauth.socialaccount.adapter import DefaultSocialAccountAdapter
from django.db import transaction


logger = logging.getLogger("maynardchess_social")


class SocialAccountAdapter(DefaultSocialAccountAdapter):
    def can_authenticate_by_email(self, login, email):
        """allauth calls this with a provider-verified email, before it looks
        up which user has that address.
        """
        # An explicit connection goes to the signed-in user. Matching by email
        # would instead point it at, and verify an address on, another user.
        if login.state.get("process") in ("connect", "redirect"):
            return False
        allowed = super().can_authenticate_by_email(login, email)
        if allowed:
            release_unconfirmed_claims(self.request, email.lower())
        return allowed


def release_unconfirmed_claims(request, email):
    """Take an unconfirmed address away from accounts verified under another.

    The caller has proof that the person signing in owns the address. Removing
    the claim, and not just declining the match, lets them get their own
    account. Accounts with no verified address are left for the takeover in
    maynardchess_social.
    """
    if EmailAddress.objects.is_verified(email):
        return  # allauth prefers the account that confirmed it
    for user in filter_users_by_email(email):
        verified = EmailAddress.objects.get_verified(user)
        if verified is None:
            continue
        # email_removed makes django_mailman3 unlink the address in Mailman
        # core. One transaction with the receivers: if one raises, the sign-in
        # fails and nothing changes here.
        with transaction.atomic():
            EmailAddress.objects.filter(
                user=user, email__iexact=email, verified=False).delete()
            if (user_email(user) or "").lower() == email:
                user_email(user, verified.email, commit=True)
            email_removed.send(
                sender=EmailAddress, request=request, user=user,
                email_address=EmailAddress(user=user, email=email))
        logger.warning("removed unconfirmed address claim: user_id=%s", user.pk)
