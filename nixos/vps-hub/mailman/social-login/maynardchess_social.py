"""Provider-verified takeover of an unconfirmed web account (COD-139).

Loaded by the Mailman web settings in ../../mailman.nix. Django models are
imported inside the function because settings load before the app registry.

A Microsoft sign-up saves the user, an unverified address and the Microsoft
SocialAccount at once; only the login waits for the confirmation email. If the
owner of that address later signs in through a provider that verifies it
(Google, Yahoo), whatever was attached before anyone proved control of the
mailbox must not keep access.
"""

import logging

from allauth.socialaccount.signals import pre_social_login


logger = logging.getLogger("maynardchess_social")


def verify_local_email(sender, request, sociallogin, **kwargs):
    """Mark the provider-verified address verified on the matched account.

    allauth sets _did_authenticate_by_email only when a verified provider
    email matched an existing user (never for Microsoft here), and sends this
    signal before it connects the new SocialAccount.
    """
    email = getattr(sociallogin, "_did_authenticate_by_email", None)
    user = sociallogin.user
    if not email or user is None or not user.pk:
        return

    from allauth.account.models import EmailAddress
    from allauth.account.signals import email_confirmed
    from allauth.socialaccount.models import SocialAccount
    from django.db import transaction

    with transaction.atomic():
        # A user with any verified address is left alone: this provider's
        # proof says nothing about who else can use that account (see
        # maynardchess_social_adapter, which stops such a match).
        if EmailAddress.objects.filter(user=user, verified=True).exists():
            return
        pending = list(EmailAddress.objects.filter(
            user=user, email__iexact=email, verified=False))
        if not pending:
            return
        # A user with no verified address has never been able to sign in, so
        # every social account already on it was attached without proof.
        stale = SocialAccount.objects.filter(user=user)
        stale_ids = sorted(stale.values_list("pk", flat=True))
        stale.delete()  # cascades to SocialToken
        # Drop an unconfirmed password. Writing a new unusable password also
        # changes the session auth hash, ending any session for this user.
        if stale_ids or user.has_usable_password():
            user.set_unusable_password()
            user.save(update_fields=["password"])
        for address in pending:
            address.verified = True
            address.save(update_fields=["verified"])

    if stale_ids:
        logger.warning(
            "removed unconfirmed social accounts: user_id=%s socialaccount_ids=%s",
            user.pk, ",".join(str(pk) for pk in stale_ids))
    # Outside the transaction: the receivers call Mailman core over REST.
    for address in pending:
        email_confirmed.send(
            sender=EmailAddress, request=request, email_address=address)


def connect():
    pre_social_login.connect(
        verify_local_email, dispatch_uid="mc_verify_local_email")
