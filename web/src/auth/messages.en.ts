// The English catalogue of the cell origin's auth pages (R-NF-04, M3
// design section 11.2). Every user-visible string of `web/src/auth` comes
// from here, keyed by id. English is the M3 catalogue.

/** The message ids of the auth pages. */
export type AuthMessageId = keyof typeof MESSAGES;

const MESSAGES = {
  'error.cancelled': 'The passkey request was cancelled, or this device has no passkey for this site. Try again.',
  'error.unsupported': 'This browser cannot use passkeys on this site. Try another browser or device.',
  'error.refused': 'This was not accepted. Check the link, or start again.',
  'error.session': 'Your session has ended. Sign in again.',
  'error.unavailable': 'The service could not complete this now. Try again later.',
  'error.malformed': 'The reply could not be used. Try again.',
  'error.link': 'This link is incomplete. Open the whole link from your email.',

  'field.email': 'Email address',
  // The PublicLayout top bar and footer (lane m4/site). TODO(legal): the
  // privacy notice and accessibility statement wait for approved wording.
  'top.brand': 'FSTP',
  'top.nav': 'Main navigation',
  'top.calls': 'Open calls',
  'top.signin': 'Sign in',
  'top.signup': 'Create an account',
  // ADR-037: the names of the legal pages behind the footer links.
  'footer.privacy': 'Privacy notice',
  'footer.accessibility': 'Accessibility statement',
  'footer.imprint': 'Imprint',
  'footer.terms': 'Terms of use',
  'footer.attribution': 'This service runs on the FSTP platform.',
  // ADR-034: the funding card of each active programme (I-69, R-NF-04).
  'funding.label': 'EU funding',
  'funding.alt': 'Funded by the European Union',
  'funding.grant': 'Grant agreement number',
  'funding.coordinator': 'Coordinator',
  'funding.contact': 'Contact',
  'funding.not_set': 'Not set yet',
  'field.email.missing': 'Enter your email address.',
  'field.email.invalid': 'Enter an email address in the form name@example.org.',

  'login.title': 'Sign in',
  'login.passkey.heading': 'Sign in with your passkey',
  'login.passkey.intro': 'Your device asks for its lock, such as a fingerprint or a PIN.',
  'login.passkey': 'Sign in with a passkey',
  'login.passkey.needed': 'The page you asked for needs a sign-in with a passkey. Sign in with your passkey to open it.',
  'login.magic.heading': 'Sign in with an email link',
  'login.magic.intro':
    'Applicant accounts can ask for a sign-in link when the programme allows it. Staff accounts sign in with a passkey.',
  'login.magic.submit': 'Send me a link',
  'login.magic.sent':
    'If this address may sign in with a link, a link is on its way. It works once and expires soon.',
  'login.more': 'Other options',
  'login.signup': 'Create an account',
  'login.recovery': 'Recover your account',

  'signup.title': 'Create an account',
  'signup.sent.title': 'Check your email',
  'signup.sent.heading': 'Confirmation link sent',
  'signup.sent.again': 'Wrong address? Start again.',
  'signup.intro': 'Enter your email address. We send you a link to confirm it. That is all you need to apply.',
  'signup.submit': 'Continue',
  'signup.sent': 'Check your email. If this address can be used, a link to continue is on its way.',
  'signup.register.title': 'Finish your registration',
  'signup.register.intro': 'Your email address is confirmed. Finish to start. Later you sign in with a link we email to you.',
  'signup.finish': 'Finish registration',
  'signup.passkey.optional': 'Optional: create a passkey on this device instead. It lets you sign in without email links.',
  'signup.passkey.needed': 'This organisation asks for a passkey. Create one on this device to finish.',
  'signup.register': 'Create a passkey',
  // ADR-008 "Registration code" (Daniel, 2026-11-22).
  'signup.code.intro': 'Or type the 6-digit code from the email.',
  'signup.code.label': 'Code from the email',
  'signup.code.submit': 'Continue with the code',
  'signup.code.wrong': 'This code does not work. Check it, or open the link in the email.',
  // ADR-008 "Later passkey" (Daniel, 2026-11-22).
  'offer.title': 'Add a passkey',
  'offer.intro': 'A passkey lets you sign in on this device without waiting for an email. We send you a link. Open it on this device to create the passkey.',
  'offer.send': 'Send me a link',
  'offer.later': 'Not now',
  'offer.sent': 'Check your email. Open the link on this device to create your passkey.',
  'offer.continue': 'Continue',
  'offer.failed': 'The link could not be sent now. You can try again later from your account page.',

  'invite.title': 'Create a passkey',
  'invite.intro': 'Create a passkey on this device to accept the invitation and sign in.',
  'invite.register': 'Create a passkey',

  'magic.title': 'Confirm sign-in',
  'magic.intro': 'Select the button to sign in with this link. The link works once.',
  'magic.confirm': 'Sign in',

  'recovery.title': 'Recover your account',
  'recovery.intro': 'Enter the email address of your account. We send you a link to continue.',
  'recovery.submit': 'Send a recovery link',
  'recovery.sent': 'If this address has an account, a recovery link is on its way.',
  'recovery.proof.intro': 'Select the button to continue the recovery of your account. The link works once.',
  'recovery.proof.confirm': 'Continue the recovery',
  'recovery.checking': 'Checking your link.',
  'recovery.path.second_admin':
    'Another tenant admin must approve this recovery. You then get an email with a link to finish.',
  'recovery.path.operator':
    'The platform operator must verify this recovery. You then get an email with a link to finish.',
  'recovery.path.host':
    'The administrator of your host must approve this recovery on the host console. You then get an email with a link to finish.',
  'recovery.complete.title': 'Create a new passkey',
  'recovery.complete.intro':
    'Creating a new passkey removes your old passkeys and ends every session of your account.',
  'recovery.complete': 'Create a new passkey',
  'recovery.approve.title': 'Approve an account recovery',
  'recovery.approve.intro':
    'Approve only when you have checked that the person who asks is the holder of the account.',
  'recovery.approve': 'Approve the recovery',
  'recovery.approved': 'The recovery is approved. The account holder can now finish it.',

  'account.title': 'Your account',
  // Interim, design section 15.0 (2026-10-31): the way back to the home page.
  'account.nav': 'Main navigation',
  'account.nav.home': 'Home',
  'account.nav.assignments': 'My assignments',
  'account.nav.irc-cases': 'My cases',
  'account.nav.onboarding': 'Onboarding',
  'account.nav.setup': 'Create a programme',
  'account.nav.creator': 'Programme editor',
  'account.nav.approvals': 'Approvals',
  'account.nav.erasures': 'Erasures',
  'account.nav.members': 'Members',
  'account.nav.proposals': 'My applications',
  'account.nav.grants': 'Grants',
  'account.nav.operations': 'Operations',
  'account.nav.calls': 'Open calls',
  'account.nav.account': 'Account',
  // The app shell of the account page (appshell.ts), as `home/messages.en.ts` words it.
  'shell.brand_home': ', FSTP home',
  'shell.section': 'Navigation',
  'shell.chip': 'Signed in as {roles}',
  'shell.chip_none': 'Signed in',
  'shell.role_join': ', ',
  'shell.mailbox': 'Mailbox',
  'shell.mailbox_count': 'Mailbox ({count})',
  'shell.id_checks': 'ID checks waiting ({count})',
  'shell.notifications': 'Notifications',
  'shell.tools': 'Account tools',
  'shell.security': 'Passkeys and sessions',
  'role.programme_manager': 'Programme manager',
  'role.call_drafter': 'Call drafter',
  'role.fstp_coordinator': 'FSTP coordinator',
  'role.committee_member': 'Committee member',
  'role.committee_chair': 'Committee chair',
  'role.irc_member': 'IRC member',
  'role.applicant': 'Applicant',
  'role.applicant_team_member': 'Applicant team member',
  'role.guardian': 'Guardian',
  'role.tenant_admin': 'Tenant admin',
  'role.finance_approver': 'Finance approver',
  'role.payment_releaser': 'Payment releaser',
  'role.contract_signatory': 'Contract signatory',
  'role.financial_signatory': 'Financial signatory',
  'role.legal_signatory': 'Legal signatory',
  'role.auditor': 'Auditor',
  'account.sessions': 'Sessions',
  'account.session.passkey': 'Signed in with a passkey',
  'account.session.magic_link': 'Signed in with an email link',
  'account.session.other': 'Signed in',
  'account.session.detail': 'Started {started}. Last used {last_used}.',
  'account.session.current': 'This session',
  'account.session.end': 'End this session',
  'account.session.signout': 'Sign out',
  'account.session.ended': 'The session is ended.',
  'account.devices': 'Passkeys',
  'account.device.label': 'Passkey ending {suffix}',
  'account.device.current': 'Used for this session',
  'account.device.disabled': 'Disabled. Remove it and add a new passkey.',
  'account.device.remove': 'Remove passkey ending {suffix}',
  'account.device.removed': 'The passkey is removed.',
  'account.passkey.add': 'Add a passkey',
  'account.passkey.added': 'The passkey is added.',
  // SA-11. TODO(legal): the privacy notice needs a line for this
  // processing. Daniel supplies the wording. No legal text is held here.
  'account.name.heading': 'Display name',
  'account.name.intro':
    'Your display name helps the tenant admins and the programme managers recognise you on the team and member pages. Applicants and reviewers never see it. It is optional.',
  'account.name.label': 'Display name',
  'account.name.hint': 'Plain text, at most 100 characters.',
  'account.name.none': 'You have not set a display name.',
  'account.name.save': 'Save display name',
  'account.name.clear': 'Remove display name',
  'account.name.saved': 'Your display name is saved.',
  'account.name.cleared': 'Your display name is removed.',
  'account.name.invalid': 'Use at most 100 characters of plain text, without < or >.',
  // SA-11 amendment: the refusal names no other account.
  'account.name.taken': 'This name is already used in your organisation.',


  'stepup.title': 'Confirm with your passkey',
  'stepup.intro': 'This action needs a fresh confirmation with your passkey.',
  'stepup.confirm': 'Confirm',
  'stepup.cancel': 'Cancel',
} as const;

/** The English catalogue. */
export const AUTH_EN = { locale: 'en', messages: MESSAGES } as const;
