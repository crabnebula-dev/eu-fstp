//! The tenant arm of the one dispatch (M4 design sections 2.2 J0, 3.5
//! and 3.7; R-TN-01, R-LG-03, SoD-07, I-77, I-78, Q31; lane m4tenant).
//!
//! A tenant command runs the steps of design section 3.7 in order, after
//! the steps every call shares (principal, session strength, channel and
//! rate limits):
//!
//! 1. **Decode** with the strict decoder of `crate::tenant`.
//! 2. **Admin set.** The caller must be a tenant admin of the ledger's
//!    admin set (Q31 A). The ledger alone owns that set.
//! 3. **Facts.** Each prober check the command needs runs once, in this
//!    request (Q5). The outcome travels in the command.
//! 4. **Precheck** with `fstp_engine::tenant::precheck_tenant`, so a
//!    refusal names its tenant rule.
//! 5. **Dry run** with web semantics, its vault answers recorded.
//! 6. **Step-up** for a high-risk operation: a proof for this digest, or
//!    a challenge bound to it (I-78).
//! 7. **Execute.** The data protection contact goes to the cell's text
//!    store only now, so a refused call stores no text. A save of the
//!    Inference step carries a configuration id drawn from the id port,
//!    under which the engine records the inference configuration (design
//!    3.5).
//!
//! # The ledger governs the tenant
//!
//! Design 3.5: "Every change is a ledger record." Once the cell's ledger
//! holds the tenant part, dispatch reads from it alone: the admin set
//! ([`is_admin`], which also feeds the principal and the attested `Ctx`),
//! P-74 ([`mcp_settings`]) and the publication configuration
//! ([`inference`]).
//!
//! # Interim readings, pending Daniel and the lead
//!
//! - A cell whose ledger holds no tenant part yet keeps the M3 port's
//!   attested admin set, its P-74 and its inference record, as before M4.
//!   A production cell appends the provisioning record at first start,
//!   so this covers only cells and worlds from before the tenant part.
//! - The data protection contact goes to the cell's text store as a
//!   confidential text of the tenant (`TextOwner::Tenant`, Q22). As for
//!   every other text, this core caches it to show it again. A restarted
//!   core reads it back from the text store under the tenant admin's
//!   read clearance, checked against its digest.
//! - P-70 to P-72 are recorded and shown here, but the M3 session and
//!   step-up ports enforce their own values. Those ports do not read the
//!   ledger yet, which is a seam of the lead.
//! - The P-74 `public_tools` flag has no place in `fstp_access`'s
//!   `McpSettings` yet. Public tools are not served in M4 (lane W2c).
//!   A P-74 role set that holds `Applicant` also admits an account that
//!   acts as an applicant with no binding yet.
//! - `tenant.invite_admin` draws the invitation, the invitee's account and
//!   a random invitation token, and records only the token's digest. Once
//!   appended, it hands the address and the token to the accounts port
//!   (`port::InviteKind::TenantAdmin`, ADR-026 record of lane L18), which
//!   mails the enrolment link. The e2e cell's M3 emulation mails its own.
//! - SoD-07 (Daniel, 2026-11-15): a tenant admin's `roles.grant` to their
//!   own account, naming no approval, appends `SelfGrantRequested`, the
//!   grant awaiting approval with its grantee, programme, role and dates
//!   ([`request_self_grant`]). `admin.approvals` lists it, and
//!   `admin.approve_self_grant` approves it by id ([`approve_self_grant`]).
//!   The grantee's `roles.grant` that names the approval by its id then
//!   consumes it in the grant's own entry, through the composed engine
//!   command `ApprovedSelfGrant` ([`with_approval`], lane m3/cell-routes).
//!   An id the ledger does not hold is read from M3's recorded approvals.
//! - The port prober has no absent outcome, so a cell with no prober shows
//!   `probe_failed`, not `prober_absent` (Q5). The sending-domain check
//!   names the saved domain, and the channel check the Matrix and
//!   WhatsApp choices (`Prober::sending_domain`, `Prober::channels`, ADR-026
//!   record of lane L18).

use fstp_access::{McpSettings, RoleOrApplicant};
use fstp_access::{ReadKind, TenantKind};
use fstp_domain::command::Via;
use fstp_domain::id::{AccountId, CommandId, ContentDigest, LlmConfigId, TextRef};
use fstp_domain::oracle::Query;
use fstp_domain::policy::ModelRef;
use fstp_domain::roles::Role;
use fstp_domain::time::Timestamp;
use fstp_engine::tenant::{PrecheckError, precheck_tenant};
use fstp_engine::{Command, EngineState, TenantRequest};
use fstp_tenant::{
    ActivationRequestId, ApprovalId, GrantRef, InvitationId, OnboardingStep, ProbeOutcome,
    StepValues, TenantCommand, TenantQuery, TenantRefusal, TenantState, TokenDigest,
};

use super::{
    Call, Seams, ask_vault, dry_run, exec_failed, label_of, lock, port_failed, prepare, step_up,
    vault_read_admitted,
};
use crate::model::{AdminRow, TenantAdmins};
use crate::port::PendingId;
use crate::port::{
    AsyncEngine, CellPorts, DisplayHandle, ExecMeta, OpName, Outcome, ProbeOutcome as PortOutcome,
    Prober, StepUpRef, TenantConfig, TextClass, TextOwner, TextStore,
};
use crate::tenant::{
    ActivationView, SaveRequest, SettingsView, SignatoryList, SignatoryRow, StepView, TenantView,
};
use crate::{ApiError, ErrorCode, Op, OpResult, ReadModel};
use fstp_access::ChannelVerdict;

// ---------------------------------------------------------------------------
// What the ledger governs (module documentation)
// ---------------------------------------------------------------------------

/// Whether `account` is a tenant admin (Q31 A). Once the ledger holds the
/// tenant part, its admin set alone answers. Before that, the attested set
/// of the M3 port does (interim, module documentation).
pub(super) fn is_admin<P: CellPorts>(ports: &P, state: &EngineState, account: AccountId) -> bool {
    match state.tenant.state() {
        Some(ts) => ts.is_admin(account),
        None => ports.tenant().is_tenant_admin(account),
    }
}

/// Whether `account` holds a tenant-wide Operations role: tenant admin,
/// or Financial or Legal signatory (NOTE 5). Each acts in every programme
/// of the tenant, so each counts for SoD-03 against a Receiving binding.
/// Signatory bindings live only in the ledger's tenant part, so before
/// that part exists only the admin set answers.
pub(super) fn holds_tenant_operations<P: CellPorts>(
    ports: &P,
    state: &EngineState,
    account: AccountId,
) -> bool {
    match state.tenant.state() {
        Some(ts) => ts.is_admin(account) || ts.signatories().iter().any(|(_, a)| *a == account),
        None => ports.tenant().is_tenant_admin(account),
    }
}

/// Whether the organisation is activated (ADR-021, SoD-18): a second
/// tenant admin approved its activation. The ledger alone answers once it
/// holds the tenant part. Before that the port does (interim, module
/// documentation), and its default answer is no.
pub(super) fn organisation_active<P: CellPorts>(ports: &P, state: &EngineState) -> bool {
    match state.tenant.state() {
        Some(ts) => ts.is_active(),
        None => ports.tenant().organisation_active(),
    }
}

/// P-74 as the channel policy reads it: the ledger's setting once the
/// ledger holds the tenant part, else the M3 port's (interim).
pub(super) fn mcp_settings<P: Seams>(ports: &P, state: &EngineState) -> McpSettings {
    match state.tenant.state() {
        Some(ts) => channel_settings(&ts.settings().p74),
        None => ports.mcp_settings(),
    }
}

/// The channel policy's form of a recorded P-74 value.
fn channel_settings(p74: &fstp_tenant::McpSettings) -> McpSettings {
    if !p74.enabled {
        return McpSettings::disabled();
    }
    let Some(roles) = &p74.roles else {
        return McpSettings::all_roles();
    };
    let mut allowed: Vec<RoleOrApplicant> =
        roles.iter().copied().map(RoleOrApplicant::Role).collect();
    if roles.contains(&Role::Applicant) {
        allowed.push(RoleOrApplicant::Applicant);
    }
    McpSettings::limited_to(allowed)
}

/// The configuration and primary model a publication names: the latest
/// `InferenceConfigRecorded` entry once the ledger holds the tenant part
/// (design 3.5), else the M3 port's record (interim). `None` before one
/// exists, so a publication is refused.
pub(super) fn inference<P: Seams>(
    ports: &P,
    state: &EngineState,
) -> Option<(LlmConfigId, ModelRef)> {
    match state.tenant.state() {
        Some(ts) => ts
            .publication_config()
            .map(|(config, model)| (config, ModelRef(model.as_str().to_owned()))),
        None => ports.inference(),
    }
}

/// The API error of a tenant refusal: the rule it names, never an account
/// (R-CF-03).
fn tenant_error(r: TenantRefusal) -> ApiError {
    let rule = match r {
        TenantRefusal::HighRiskViaMcp | TenantRefusal::WebOnlyViaMcp => "I-85",
        // Tenant configuration is the tenant admin's role (the
        // `roles-and-sod.md` roles table), so another caller is refused as
        // an actor. R-AC-01 governs proposal reads under P-10 only.
        TenantRefusal::NotTenantAdmin => "actor",
        TenantRefusal::StaleRevision
        | TenantRefusal::StepLocked
        | TenantRefusal::StepSkipped
        | TenantRefusal::StepsNotValidated
        | TenantRefusal::AlreadyCompleted => "R-TN-01",
        TenantRefusal::TooFewAdmins
        | TenantRefusal::AdminNotVerified
        | TenantRefusal::SelfApproval
        | TenantRefusal::GranteeNotAdmin
        | TenantRefusal::ApprovalTaken
        | TenantRefusal::ApprovalNotOpen
        | TenantRefusal::ApprovalExpired
        | TenantRefusal::NotSelfGrant
        | TenantRefusal::AlreadyAdmin
        | TenantRefusal::InvitationTaken
        | TenantRefusal::InvitationNotOpen
        | TenantRefusal::InvitationMismatch => "SoD-07",
        TenantRefusal::HoldsReceiving => "SoD-03",
        TenantRefusal::InvalidSetting(p) => p.param_id().spec_id(),
        TenantRefusal::InvalidModels
        | TenantRefusal::NotDefaultModels
        | TenantRefusal::ConfigTaken => "P-21",
        TenantRefusal::AnswerMissing => "facts_incomplete",
        TenantRefusal::InvalidInstant | TenantRefusal::Inconsistent => "ledger",
        // NOTE 5: a grant to one's own account falls under SoD-07.
        TenantRefusal::SignatorySelfGrant => "SoD-07",
        // M4 design section 15.0: a role is granted again only after it
        // ends, and only a held binding ends.
        TenantRefusal::SignatoryHeld | TenantRefusal::SignatoryNotHeld => "Input",
        TenantRefusal::NoFinancialSignatory => "SoD-14",
        TenantRefusal::NoLegalSignatory => "SoD-15",
        TenantRefusal::LastSignatory => "SoD-17",
        // SoD-18 names the approver who requested the activation. A
        // request while one is open or the organisation is active is an
        // onboarding state, as a second completion is, and an approval of
        // no open request names an unknown request.
        TenantRefusal::SelfActivationApproval => "SoD-18",
        TenantRefusal::ActivationPending | TenantRefusal::AlreadyActive => "R-TN-01",
        TenantRefusal::ActivationNotOpen => "Input",
        // R-GA-01: only an https privacy statement address stands in
        // the Guide.
        TenantRefusal::InvalidAddress => "R-GA-01",
        // M9 lane B1: the failing pairs are listed by `tenant.branding.check`.
        TenantRefusal::BrandingContrast(_) => "I-70",
        TenantRefusal::TerminologyInvalid => "I-72",
        // ADR-030: a logo outside the bounds of the logo check.
        TenantRefusal::LogoInvalid => "I-68",
        TenantRefusal::FunderProfileInvalid => "R-RP-01",
        // ADR-018: a relay is a host name and never a CrabNebula host.
        TenantRefusal::InvalidMailRelay => "I-38",
    };
    ApiError::refused(ErrorCode::Refused, rule)
}

/// The caller of `tenant.branding.set_logo` (ADR-030, lead reading of
/// 2026-11-22): a tenant admin for any slot, or a programme manager for a
/// slot of that programme. Anyone else is refused as an actor, as
/// [`admin`] refuses.
fn logo_caller<'a, P: Seams>(
    call: &'a Call<'_, P>,
    op: &Op,
) -> Result<(AccountId, &'a TenantState), ApiError> {
    let (Some(account), Some(ts)) = (call.account(), call.state.tenant.state()) else {
        return admin(call);
    };
    if ts.is_admin(account) {
        return Ok((account, ts));
    }
    let manages = crate::tenant::logo_request(&op.request)
        .ok()
        .and_then(|r| match r.slot.owner {
            fstp_tenant::LogoOwner::Programme(p) => Some(p),
            fstp_tenant::LogoOwner::Tenant => None,
        })
        .is_some_and(|p| super::brand::manages(&call.state, account, p));
    if manages {
        Ok((account, ts))
    } else {
        Err(call.refuse(ApiError::refused(ErrorCode::Refused, "actor")))
    }
}

/// The refusal of a tenant operation in a cell with no provisioning
/// record.
const fn unprovisioned() -> ApiError {
    ApiError::refused(ErrorCode::NotFound, "Input")
}

/// The tenant state of the call's snapshot, and the caller's account,
/// once the ledger's admin set holds the caller (Q31 A). Refusals are
/// audited.
fn admin<'a, P: Seams>(call: &'a Call<'_, P>) -> Result<(AccountId, &'a TenantState), ApiError> {
    let Some(account) = call.account() else {
        return Err(call.refuse(ApiError::refused(ErrorCode::Unauthenticated, "actor")));
    };
    let Some(ts) = call.state.tenant.state() else {
        // T-AUTHZ-MATRIX (lane L7): an actor refusal precedes a state
        // refusal. Before the ledger holds the tenant part, the attested
        // admin set of the M3 port judges the actor ([`is_admin`]), and
        // only an admin meets the missing tenant part.
        if !is_admin(call.ports, &call.state, account) {
            return Err(call.refuse(ApiError::refused(ErrorCode::Refused, "actor")));
        }
        return Err(call.refuse(unprovisioned()));
    };
    if !ts.is_admin(account) {
        // An actor refusal, as in `tenant_error`.
        return Err(call.refuse(ApiError::refused(ErrorCode::Refused, "actor")));
    }
    Ok((account, ts))
}

/// The tenant command of `op`, before its texts are stored. An admin
/// invitation leaves its link token in `token`.
fn build<P: Seams>(
    call: &Call<'_, P>,
    op: &Op,
    kind: TenantKind,
    token: &mut Option<[u8; 32]>,
) -> Result<(TenantCommand, Option<SaveRequest>), ApiError> {
    match kind {
        TenantKind::SaveStep => {
            let s = crate::tenant::save_request(&op.request)?;
            let cmd = TenantCommand::SaveStep {
                values: s.values.clone(),
                base: s.base,
            };
            Ok((cmd, Some(s)))
        }
        TenantKind::Complete => Ok((TenantCommand::Complete, None)),
        TenantKind::GrantSignatory => {
            let (role, account) = crate::tenant::signatory_request(&op.request)?;
            Ok((TenantCommand::GrantSignatory { role, account }, None))
        }
        TenantKind::EndSignatory => {
            let (role, account) = crate::tenant::signatory_request(&op.request)?;
            Ok((TenantCommand::EndSignatory { role, account }, None))
        }
        TenantKind::RequestActivation => Ok((
            TenantCommand::RequestActivation {
                request: ActivationRequestId::from_raw(call.draw()?),
            },
            None,
        )),
        TenantKind::ApproveActivation => Ok((
            TenantCommand::ApproveActivation {
                request: crate::tenant::activation_request(&op.request)?,
            },
            None,
        )),
        TenantKind::InviteAdmin => {
            // The email and the token go to the accounts port once the
            // invitation is appended ([`mail_admin_invitation`]).
            let _email = crate::tenant::invite_email(&op.request)?;
            let invitation = InvitationId::from_raw(call.draw()?);
            let invitee = AccountId::from_raw(call.draw()?);
            let drawn = fstp_crypto::random_array::<32>()
                .map_err(|_| ApiError::refused(ErrorCode::Unavailable, "ids"))?;
            let token_digest = TokenDigest::from_bytes(fstp_crypto::sha256(&drawn));
            *token = Some(drawn);
            Ok((
                TenantCommand::InviteAdmin {
                    invitation,
                    invitee,
                    token_digest,
                },
                None,
            ))
        }
        TenantKind::SetSetting(_) => Ok((
            TenantCommand::SetSetting {
                value: crate::tenant::setting_request(&op.request, kind)?,
            },
            None,
        )),
        // Answered by [`approve_self_grant`] before any command is built.
        TenantKind::ApproveSelfGrant => Err(ApiError::refused(ErrorCode::NotFound, "route")),
        // The summary holds a placeholder reference with id 0 and the
        // text's digest until dispatch stores it ([`stored_notice`]).
        TenantKind::SetGuideNotice => {
            let n = crate::tenant::notice_request(&op.request)?;
            Ok((n.command(crate::forms::text_ref(0, &n.summary)), None))
        }
        // ADR-037: the legal details, plain text only.
        TenantKind::SetLegalDetails => Ok((
            TenantCommand::SetLegalDetails {
                details: crate::tenant::legal_details_request(&op.request)?,
            },
            None,
        )),
        // ADR-034: the funding card defaults, plain text only.
        TenantKind::SetFundingDefaults => Ok((
            TenantCommand::SetFundingDefaults {
                defaults: crate::tenant::funding_defaults_request(&op.request)?,
            },
            None,
        )),
        TenantKind::SetBranding => {
            let tokens = crate::tenant::branding_request(&op.request)?;
            let text = fstp_brand::canonical(&tokens);
            let digest = ContentDigest::from_bytes(fstp_crypto::sha256(text.as_bytes()));
            Ok((TenantCommand::SetBranding { tokens, digest }, None))
        }
        TenantKind::SetTerminology => {
            let terminology = crate::tenant::terminology_request(&op.request)?;
            Ok((TenantCommand::SetTerminology { terminology }, None))
        }
        // The pinned CA holds a placeholder reference with id 0 and the
        // text's digest until dispatch stores it ([`stored_mail_relay`]).
        TenantKind::SetMailRelay if call.spec.name == crate::tenant::CLEAR_MAIL_RELAY => {
            Ok((TenantCommand::SetMailRelay { relay: None }, None))
        }
        TenantKind::SetMailRelay => {
            let m = crate::tenant::mail_relay_request(&op.request)?;
            let ca = m.ca_pem.as_deref().map(|p| crate::forms::text_ref(0, p));
            Ok((m.command(ca), None))
        }
        // Daniel, 2026-11-15 (late): a copy or an edit of a tenant funder
        // profile, as the next version of its id.
        TenantKind::SaveFunderProfile => {
            let (_, ts) = admin(call)?;
            let profile = crate::tenant::funder_profile_request(call.spec, &op.request, ts)
                .map_err(|e| call.refuse(e))?;
            Ok((TenantCommand::SaveFunderProfile { profile }, None))
        }
        // ADR-030: one logo slot. The file is checked here and stored only
        // after the step-up ([`stored_logo`]).
        TenantKind::SetLogo => {
            let r = crate::tenant::logo_request(&op.request)?;
            if let fstp_tenant::LogoOwner::Programme(p) = r.slot.owner
                && !super::creator_ops::programmes(&call.state).contains(&p)
            {
                return Err(ApiError::refused(ErrorCode::NotFound, "Input"));
            }
            let logo = match &r.image {
                None => None,
                Some(text) => Some(checked_logo(text, r.slot.mode)?.0),
            };
            Ok((TenantCommand::SetLogo { slot: r.slot, logo }, None))
        }
        // Answered by [`command`] before any command is built.
        TenantKind::CheckBranding => Err(ApiError::refused(ErrorCode::NotFound, "route")),
        // Recorded with a validated Inference save (design 3.5), never
        // through a route of its own.
        TenantKind::RecordInferenceConfig => Err(ApiError::refused(ErrorCode::NotFound, "route")),
    }
}

/// The logo of an upload's base64 `text` (ADR-030, I-68): the record's
/// reference and the rewritten bytes. A file the logo check refuses is
/// refused under I-68 and names no request content.
fn checked_logo(
    text: &str,
    mode: fstp_brand::ThemeMode,
) -> Result<(fstp_tenant::LogoRef, Vec<u8>), ApiError> {
    // ADR-030 lead reading of 2026-11-22: PNG only, re-encoded by
    // `fstp-png` (ADR-031). The branding page converts WebP to PNG first.
    let logo = fstp_brand::image::from_base64(text)
        .and_then(fstp_brand::image::reencode)
        .map_err(|_| ApiError::refused(ErrorCode::Refused, "I-68"))?;
    // I-70: advice on the header of the slot's mode, never a refusal.
    let header = fstp_brand::Surface::Surface1.colour(mode);
    let r = fstp_tenant::LogoRef {
        digest: ContentDigest::from_bytes(fstp_crypto::sha256(&logo.bytes)),
        format: logo.format,
        width: logo.width,
        height: logo.height,
        pdf: fstp_brand::image::pdf_image(&logo.bytes).is_some(),
        contrast_x100: fstp_brand::image::header_contrast(&logo.bytes, header),
    };
    Ok((r, logo.bytes))
}

/// Stores the logo of a `tenant.branding.set_logo` call in the blob
/// store as a brand asset, once the call is admitted (ADR-030). Its
/// address must be the digest the command names.
async fn stored_logo<P: Seams>(call: &Call<'_, P>, op: &Op) -> Result<(), ApiError> {
    let r = crate::tenant::logo_request(&op.request)?;
    let Some(text) = r.image else {
        return Ok(());
    };
    let (logo, bytes) = checked_logo(&text, r.slot.mode)?;
    use crate::port::BlobStore as _;
    let stored = call
        .ports
        .blobs()
        .put(crate::port::BlobOwner::Brand, &bytes)
        .await
        .map_err(|e| port_failed(e, "blob"))?;
    if stored.0 == logo.digest.bytes() {
        Ok(())
    } else {
        Err(ApiError::refused(ErrorCode::Unavailable, "blob"))
    }
}

/// Runs the prober checks `cmd` needs in `ts`, once, and returns the
/// request with their outcomes (Q5). A failed probe, or a prober that
/// reports none, fails the step.
async fn with_facts<P: Seams>(
    call: &Call<'_, P>,
    ts: &TenantState,
    cmd: TenantCommand,
) -> (TenantRequest, Option<crate::port::DomainRecords>) {
    let mut records = None;
    let probes: Vec<fstp_tenant::ProbeKind> = fstp_tenant::queries(ts, &cmd)
        .into_iter()
        .filter_map(|q| match q {
            TenantQuery::Probe(k) => Some(k),
            _ => None,
        })
        .collect();
    // ADR-026 record of lane L18: the Channels step names Matrix and
    // WhatsApp, which its probe reads beside email.
    let (matrix, whatsapp) = match &cmd {
        TenantCommand::SaveStep {
            values:
                StepValues::Channels {
                    matrix_homeserver,
                    whatsapp,
                },
            ..
        } => (matrix_homeserver.is_some(), *whatsapp),
        _ => (false, false),
    };
    let mut req = TenantRequest::new(cmd);
    for kind in probes {
        let prober = call.ports.prober();
        let outcome = match &kind {
            fstp_tenant::ProbeKind::SendingDomain(d) => {
                match prober.sending_domain(d.as_str()).await {
                    crate::port::DomainProbe::Aggregate(outcome) => outcome,
                    crate::port::DomainProbe::Records(checked) => {
                        let outcome = checked.outcome();
                        records = Some(checked);
                        outcome
                    }
                }
            }
            fstp_tenant::ProbeKind::Channels => prober.channels(matrix, whatsapp).await,
        };
        let outcome = match outcome {
            PortOutcome::Pass => ProbeOutcome::Passed,
            PortOutcome::Fail => ProbeOutcome::Failed,
        };
        req.facts.probe(kind, outcome);
    }
    (req, records)
}

/// Stores the data protection contact `s` in the cell's text store, as a
/// confidential text of the tenant (Q22), and caches it as every stored
/// text is cached. The reference names the store's id and the text's
/// digest.
async fn stored_contact<P: Seams>(call: &Call<'_, P>, s: &str) -> Result<TextRef, ApiError> {
    let r = call
        .ports
        .texts()
        .put(TextClass::Confidential, TextOwner::Tenant, s.as_bytes())
        .await
        .map_err(|e| port_failed(e, "text"))?;
    let r = crate::forms::text_ref(r.0, s);
    lock(&call.st.content).remember(r, s);
    Ok(r)
}

/// The `SetGuideNotice` of `op` with its summary stored in the cell's
/// text store, as a public text of the tenant, since the published Guide
/// shows it (R-GA-01). It runs only once the command is admitted, so a
/// refused call stores no text.
async fn stored_notice<P: Seams>(call: &Call<'_, P>, op: &Op) -> Result<TenantCommand, ApiError> {
    let n = crate::tenant::notice_request(&op.request)?;
    let r = call
        .ports
        .texts()
        .put(TextClass::Public, TextOwner::Tenant, n.summary.as_bytes())
        .await
        .map_err(|e| port_failed(e, "text"))?;
    Ok(n.command(crate::forms::text_ref(r.0, &n.summary)))
}

/// The `SetMailRelay` of `op` with its pinned CA, if any, stored in the
/// cell's text store as a public text of the tenant: a CA certificate is
/// public. It runs only once the command is admitted (ADR-018).
async fn stored_mail_relay<P: Seams>(
    call: &Call<'_, P>,
    op: &Op,
) -> Result<TenantCommand, ApiError> {
    let m = crate::tenant::mail_relay_request(&op.request)?;
    let ca = match &m.ca_pem {
        None => None,
        Some(pem) => {
            let r = call
                .ports
                .texts()
                .put(TextClass::Public, TextOwner::Tenant, pem.as_bytes())
                .await
                .map_err(|e| port_failed(e, "text"))?;
            Some(crate::forms::text_ref(r.0, pem))
        }
    };
    Ok(m.command(ca))
}

/// The values of `save` with its data protection contact stored.
async fn stored_values<P: Seams>(
    call: &Call<'_, P>,
    save: &SaveRequest,
) -> Result<StepValues, ApiError> {
    match (&save.values, &save.contact) {
        (StepValues::Organisation { signatories, .. }, Some(text)) => {
            Ok(StepValues::Organisation {
                data_protection_contact: stored_contact(call, text).await?,
                signatories: signatories.clone(),
            })
        }
        (v, _) => Ok(v.clone()),
    }
}

/// The API error of a precheck refusal.
fn precheck_error(e: PrecheckError) -> ApiError {
    match e {
        PrecheckError::Unprovisioned => unprovisioned(),
        PrecheckError::Refused(r) => tenant_error(r),
    }
}

/// A tenant command operation (module documentation).
///
/// Through MCP (ADR-013 amendment of 2026-11-20), a tenant command runs
/// only as a pending action, which stops after the dry run (step 6), and
/// the brand check, which records nothing. Everything else stays web only
/// (I-85). `pending` names the action a web confirmation runs, which the
/// execution records.
pub(super) async fn command<P: Seams>(
    call: &Call<'_, P>,
    op: &Op,
    kind: TenantKind,
    verdict: ChannelVerdict,
    pending: Option<PendingId>,
) -> Result<OpResult, ApiError> {
    let prepared = verdict == ChannelVerdict::Prepare;
    if call.caller.via() != Via::Web
        && !prepared
        && !(kind == TenantKind::CheckBranding && !call.spec.high_risk)
    {
        return Err(call.refuse(ApiError::refused(ErrorCode::NotExposed, "I-85")));
    }
    let (account, ts) = if kind == TenantKind::SetLogo {
        logo_caller(call, op)?
    } else {
        admin(call)?
    };
    // A self-grant approval and the brand check are never prepared: the
    // one has no tool, and the other records nothing.
    if prepared
        && matches!(
            kind,
            TenantKind::ApproveSelfGrant | TenantKind::CheckBranding
        )
    {
        return Err(call.refuse(ApiError::NotImplemented(
            "a tenant operation that is never prepared",
        )));
    }
    if kind == TenantKind::ApproveSelfGrant {
        return approve_self_grant(call, op, account, ts).await;
    }
    if kind == TenantKind::CheckBranding {
        // I-70: the failing pairs, and nothing is saved (M9 lane B1).
        let tokens = crate::tenant::branding_request(&op.request).map_err(|e| call.refuse(e))?;
        return Ok(OpResult::Done {
            body: ReadModel::Tenant(TenantView::BrandingCheck(fstp_brand::failing_pairs(
                &tokens,
            ))),
            seq: None,
        });
    }
    let mut token = None;
    let (tenant_cmd, save) = build(call, op, kind, &mut token).map_err(|e| call.refuse(e))?;
    let (mut req, records) = with_facts(call, ts, tenant_cmd).await;
    if matches!(
        req.command,
        TenantCommand::SaveStep {
            values: StepValues::Inference(_),
            ..
        }
    ) {
        // The engine records the inference configuration under this id
        // when the save validates (design 3.5).
        let id = call.draw().map_err(|e| call.refuse(e))?;
        req.inference_config = Some(LlmConfigId::from_raw(id));
    }
    let command_id = CommandId::from_bytes(call.draw().map_err(|e| call.refuse(e))?.to_be_bytes());
    let cmd = Command::Tenant(req);
    let ctx = call.ctx(account, &cmd, Via::Web, command_id);
    if let Command::Tenant(r) = &cmd {
        precheck_tenant(&call.state, r, account, &ctx)
            .map_err(|e| call.refuse(precheck_error(e)))?;
    }
    dry_run(call, account, &cmd, ctx)
        .await
        .map_err(|e| call.refuse(e))?;
    // Step 6 (I-85): nothing is stored or appended for a prepared call
    // but the pending action.
    if prepared {
        return prepare(call, op, account).await;
    }
    let proof = if call.spec.high_risk {
        match step_up(call, call.digest)
            .await
            .map_err(|e| call.refuse(e))?
        {
            Ok(p) => Some(p),
            Err(ask) => {
                let _ = call.audit(Outcome::Refused("I-78"), None);
                return Ok(ask);
            }
        }
    } else {
        None
    };
    let cmd = match (cmd, &save) {
        (Command::Tenant(mut r), Some(s)) => {
            let values = stored_values(call, s).await.map_err(|e| call.refuse(e))?;
            r.command = TenantCommand::SaveStep {
                values,
                base: s.base,
            };
            Command::Tenant(r)
        }
        (c, _) => c,
    };
    let cmd = match cmd {
        Command::Tenant(r) if kind == TenantKind::SetLogo => {
            stored_logo(call, op).await.map_err(|e| call.refuse(e))?;
            Command::Tenant(r)
        }
        Command::Tenant(mut r) if kind == TenantKind::SetGuideNotice => {
            r.command = stored_notice(call, op).await.map_err(|e| call.refuse(e))?;
            Command::Tenant(r)
        }
        Command::Tenant(mut r)
            if kind == TenantKind::SetMailRelay
                && call.spec.name != crate::tenant::CLEAR_MAIL_RELAY =>
        {
            r.command = stored_mail_relay(call, op)
                .await
                .map_err(|e| call.refuse(e))?;
            Command::Tenant(r)
        }
        c => c,
    };
    let meta = ExecMeta {
        via: Via::Web,
        session: call.caller.session,
        agent: call.caller.agent,
        op: OpName(call.spec.name),
        request: call.digest,
        step_up: proof,
        pending,
        second_tenant_admin: None,
    };
    let invited = match &cmd {
        Command::Tenant(TenantRequest {
            command:
                TenantCommand::InviteAdmin {
                    invitation,
                    invitee,
                    ..
                },
            ..
        }) => Some((*invitation, *invitee)),
        _ => None,
    };
    match call.ports.engine().execute(cmd, ctx, meta).await {
        Ok(seq) => {
            if let (Some((invitation, invitee)), Some(t)) = (invited, token) {
                mail_admin_invitation(call, op, invitation, invitee, t)
                    .await
                    .map_err(|e| call.refuse(e))?;
            }
            let body = match &save {
                Some(s) => {
                    let after = call.ports.engine().snapshot();
                    // A concurrent save may have replaced the domain by the time we read.
                    let records = records.filter(|_| {
                        after
                            .tenant
                            .state()
                            .and_then(|state| state.saved_values(s.values.step()))
                            == Some(&s.values)
                    });
                    ReadModel::Tenant(TenantView::Step(
                        step_view(call, &after, s.values.step(), None, records)
                            .await
                            .map_err(|e| call.refuse(e))?,
                    ))
                }
                None => ReadModel::Accepted,
            };
            Ok(OpResult::Done {
                body,
                seq: Some(seq),
            })
        }
        Err(e) => Err(call.refuse(exec_failed(e))),
    }
}

/// Hands the address, the invitee and the link token of an appended
/// admin invitation to the accounts port, which mails the enrolment link
/// (SoD-07, J0, ADR-026 record of lane L18). Nothing else receives the
/// token: the reply, the ledger and the audit log name only its digest.
/// A port failure refuses the call with the invitation recorded and no
/// link mailed, as for `creator.invite`. The admin invites again.
async fn mail_admin_invitation<P: Seams>(
    call: &Call<'_, P>,
    op: &Op,
    invitation: InvitationId,
    invitee: AccountId,
    token: [u8; 32],
) -> Result<(), ApiError> {
    use crate::port::Accounts as _;
    let email = crate::tenant::invite_email(&op.request)?;
    let kind = crate::port::InviteKind::TenantAdmin {
        invitation,
        invitee,
        email,
        token: crate::port::LinkToken::from_bytes(token),
    };
    call.ports
        .accounts()
        .invite(kind)
        .await
        .map(|_| ())
        .map_err(|e| super::port_failed(e, "accounts"))
}

/// The text of a stored data protection contact, if `values` hold one:
/// the one this core holds, else the text store's under a read's
/// `clearance`. A contact neither gives, or whose text no longer matches
/// its digest, fails closed.
async fn contact_text<P: Seams>(
    call: &Call<'_, P>,
    values: &StepValues,
    clearance: Option<&fstp_access::ReadClearance>,
) -> Result<Option<String>, ApiError> {
    let StepValues::Organisation {
        data_protection_contact: r,
        ..
    } = values
    else {
        return Ok(None);
    };
    let held = lock(&call.st.content).text(*r).map(str::to_owned);
    match (held, clearance) {
        (Some(t), _) if crate::forms::text_digest(&t) == r.digest() => Ok(Some(t)),
        (None, Some(c)) => super::unrefused_text(call, *r, c).await.map(Some),
        _ => Err(super::text_unknown()),
    }
}

/// The view of `step` in `state`. A read passes its `clearance`.
async fn step_view<P: Seams>(
    call: &Call<'_, P>,
    state: &EngineState,
    step: OnboardingStep,
    clearance: Option<&fstp_access::ReadClearance>,
    records: Option<crate::port::DomainRecords>,
) -> Result<StepView, ApiError> {
    let ts = state.tenant.state().ok_or_else(unprovisioned)?;
    let values = match ts.saved_values(step) {
        None => None,
        Some(v) => {
            let contact = contact_text(call, v, clearance).await?;
            Some(
                crate::tenant::values_json(v, contact.as_deref())
                    .ok_or(ApiError::refused(ErrorCode::Unavailable, "ledger"))?,
            )
        }
    };
    let accepted = if step == OnboardingStep::Agreements {
        state.tenant.agreements()
    } else {
        None
    };
    let mut view = StepView::new(
        step,
        ts.status(step),
        ts.revision(),
        values,
        ts.saved_outcome(step),
        accepted,
    );
    if step == OnboardingStep::DomainsAndEmail {
        view.dkim_selector = call.ports.prober().dkim_selector().map(str::to_owned);
        view.dns_records = records;
    }
    Ok(view)
}

/// The most delivery rows one `tenant.deliveries` read shows.
const DELIVERY_PAGE: u32 = 200;

/// M6 lane L6-API, M6 design section 6: `tenant.get_mail_relay` and
/// `tenant.deliveries`, tenant admin reads as the settings are. The relay
/// shows its host and whether a CA is pinned, never the name of the
/// credential's secret. A delivery row has no body and no address
/// (I-27).
/// `tenant.funder_profiles` (Daniel, 2026-11-15 late): every shipped
/// profile version, then every tenant-owned version, by id and version.
/// `authorize_read` admitted the caller as a tenant admin.
pub(super) fn funder_profiles<P: Seams>(call: &Call<'_, P>) -> Result<ReadModel, ApiError> {
    let (_, ts) = admin(call)?;
    let hex = |b: &[u8]| crate::action::hex(b);
    let mut rows: Vec<crate::views::ProfileRow> = fstp_report::profile::shipped_files()
        .map(|(id, version, bytes)| crate::views::ProfileRow {
            id: id.to_owned(),
            version,
            tenant: false,
            digest: hex(&fstp_crypto::sha256(bytes)),
            source: None,
            text: String::from_utf8_lossy(bytes).into_owned(),
        })
        .collect();
    rows.extend(ts.funder_profiles().map(|p| crate::views::ProfileRow {
        id: p.id.clone(),
        version: p.version,
        tenant: true,
        digest: hex(&p.digest.bytes()),
        source: p.source.clone(),
        text: p.text.clone(),
    }));
    Ok(ReadModel::FunderProfiles(rows))
}

pub(super) async fn mail_read<P: Seams>(
    call: &Call<'_, P>,
    kind: ReadKind,
) -> Result<ReadModel, ApiError> {
    use crate::port::Outbox as _;
    let (_, ts) = admin(call)?;
    if kind == ReadKind::GetMailRelay {
        let relay = ts
            .mail_relay()
            .map(|r| (r.host.as_str().to_owned(), r.ca.is_some()));
        return Ok(ReadModel::MailRelay(crate::views::MailRelayView { relay }));
    }
    let page = crate::port::Page {
        offset: 0,
        limit: DELIVERY_PAGE,
    };
    let rows = call
        .ports
        .outbox()
        .deliveries(page)
        .await
        .map_err(|e| call.refuse(port_failed(e, "I-26")))?;
    Ok(ReadModel::Deliveries(rows))
}

/// A tenant read: `tenant.get_step`, `tenant.settings`,
/// `tenant.list_admins`, `tenant.list_signatories` or
/// `tenant.get_activation`. `authorize_read` admitted the caller as a tenant
/// admin through [`is_admin`]. The tenant part must exist, and its admin
/// set holds the caller (Q31 A). Refusals are audited.
pub(super) async fn read<P: Seams>(
    call: &Call<'_, P>,
    op: &Op,
    kind: ReadKind,
    clearance: &fstp_access::ReadClearance,
) -> Result<ReadModel, ApiError> {
    let (account, ts) = admin(call)?;
    let view = match kind {
        ReadKind::GetOnboarding => {
            let step = op
                .request
                .get("step")
                .and_then(fstp_json::Value::as_str)
                .and_then(OnboardingStep::from_name)
                .ok_or_else(|| call.refuse(ApiError::bad_request(crate::forms::REQUEST_RULE)))?;
            TenantView::Step(
                step_view(call, &call.state, step, Some(clearance), None)
                    .await
                    .map_err(|e| call.refuse(e))?,
            )
        }
        ReadKind::GetTenantSettings => TenantView::Settings(
            SettingsView::of(ts.settings())
                .ok_or_else(|| call.refuse(ApiError::refused(ErrorCode::Unavailable, "ledger")))?,
        ),
        ReadKind::ListTenantAdmins => {
            // Each row shows a vault answer about another person, so the
            // read shares the H-07 limit of the dry runs.
            vault_read_admitted(call, account)?;
            let mut rows = Vec::new();
            for a in ts.admins() {
                let verified = ask_vault(call, &Query::IsVerified { account: *a })
                    .await?
                    .holds;
                rows.push(AdminRow {
                    account: *a,
                    handle: DisplayHandle(label_of(call, *a).await?),
                    verified,
                    current: *a == account,
                });
            }
            TenantView::Admins(
                TenantAdmins::new(rows).with_invitation(ts.has_open_admin_invitation()),
            )
        }
        ReadKind::ListSignatories => {
            // NOTE 5: each row names its account, role and handle, and no
            // programme. No vault answer is shown, since a signatory needs
            // no verified identity (SoD-09 covers Drafting and Judging).
            let mut rows = Vec::new();
            for (role, a) in ts.signatories() {
                rows.push(SignatoryRow {
                    account: *a,
                    role: *role,
                    handle: DisplayHandle(label_of(call, *a).await?),
                });
            }
            TenantView::Signatories(SignatoryList::new(rows))
        }
        ReadKind::GetActivation => TenantView::Activation(ActivationView {
            state: ts.activation(),
            onboarding_complete: ts.completed(),
        }),
        // The parent routes the five tenant reads above here, and no other.
        _ => return Err(call.refuse(ApiError::refused(ErrorCode::Refused, "R-AC-01"))),
    };
    Ok(ReadModel::Tenant(view))
}

// ---------------------------------------------------------------------------
// SoD-07: self-grants awaiting a second admin (Daniel, 2026-11-15)
// ---------------------------------------------------------------------------

/// A role grant to the caller's own account that awaits a second tenant
/// admin: the grant, its start and its end.
pub(super) struct SelfGrant {
    grant: GrantRef,
    start: Timestamp,
    end: Option<Timestamp>,
}

/// The self-grant of `cmd`, when it is one that awaits approval: a
/// `GrantRole` by a tenant admin of the ledger's admin set to their own
/// account, with no recorded approval named (`second`). Every other
/// grant runs as before.
pub(super) fn self_grant_of<P: Seams>(
    call: &Call<'_, P>,
    account: AccountId,
    cmd: &Command,
    second: Option<AccountId>,
) -> Option<SelfGrant> {
    let Command::Core(fstp_domain::Command::GrantRole {
        account: grantee,
        programme,
        role,
        start,
        end,
        ..
    }) = cmd
    else {
        return None;
    };
    let admin = call
        .state
        .tenant
        .state()
        .is_some_and(|ts| ts.is_admin(account));
    (*grantee == account && second.is_none() && admin).then_some(SelfGrant {
        grant: GrantRef {
            grantee: account,
            programme: *programme,
            role: *role,
        },
        start: *start,
        end: *end,
    })
}

/// A SoD-07 approval the ledger recorded, named by a `roles.grant`
/// request's `approval` (lane m3/cell-routes).
#[derive(Clone, Copy, Debug)]
pub(super) struct LedgerApproval {
    /// The approval, which took the id of its `SelfGrantRequested`.
    pub(super) approval: ApprovalId,
    /// The approving tenant admin, from `SelfGrantApproved`.
    pub(super) approver: AccountId,
}

/// The ledger approval the request's `approval` names, if the tenant part
/// recorded one under that id. Any other id is M3's.
pub(super) fn ledger_approval<P: Seams>(
    call: &Call<'_, P>,
    request: &fstp_json::Object,
) -> Option<LedgerApproval> {
    let id = ApprovalId::from_raw(crate::forms::id_param(request, "approval")?);
    let ts = call.state.tenant.state()?;
    ts.approvals().get(&id).map(|a| LedgerApproval {
        approval: id,
        approver: a.approver,
    })
}

/// `cmd` composed with its ledger approval, when the request names one:
/// the `GrantRole` names the approver as its second admin, and
/// `fstp_engine::ApprovedSelfGrant` consumes the approval in the grant's
/// own entry (SoD-07, TH-05). The engine checks the approver, the
/// grantee, the programme, the role and the requested dates against the
/// ledger. An approval named for any other command is refused.
pub(super) fn with_approval(
    cmd: Command,
    ledger: Option<LedgerApproval>,
) -> Result<Command, ApiError> {
    let Some(l) = ledger else {
        return Ok(cmd);
    };
    let Command::Core(mut grant) = cmd else {
        return Err(ApiError::refused(ErrorCode::Refused, "SoD-07"));
    };
    if let fstp_domain::Command::GrantRole { second_admin, .. } = &mut grant {
        *second_admin = Some(l.approver);
    }
    fstp_engine::ApprovedSelfGrant::new(l.approval, grant)
        .map(Command::ApprovedSelfGrant)
        .ok_or(ApiError::refused(ErrorCode::Refused, "SoD-07"))
}

/// Takes the step-up of a high-risk call: `Ok(Some(proof))`, or the
/// challenge to answer as `Err`, audited under I-78.
async fn stepped_up<P: Seams>(call: &Call<'_, P>) -> Result<Result<StepUpRef, OpResult>, ApiError> {
    match step_up(call, call.digest)
        .await
        .map_err(|e| call.refuse(e))?
    {
        Ok(p) => Ok(Ok(p)),
        Err(ask) => {
            let _ = call.audit(Outcome::Refused("I-78"), None);
            Ok(Err(ask))
        }
    }
}

/// Executes the tenant command `cmd` of `account` with the step-up
/// `proof`, after its precheck and dry run.
async fn run_tenant<P: Seams>(
    call: &Call<'_, P>,
    account: AccountId,
    cmd: TenantCommand,
    proof: Option<StepUpRef>,
) -> Result<fstp_ledger::Seq, ApiError> {
    let command_id = CommandId::from_bytes(call.draw().map_err(|e| call.refuse(e))?.to_be_bytes());
    let cmd = Command::Tenant(TenantRequest::new(cmd));
    let ctx = call.ctx(account, &cmd, Via::Web, command_id);
    if let Command::Tenant(r) = &cmd {
        precheck_tenant(&call.state, r, account, &ctx)
            .map_err(|e| call.refuse(precheck_error(e)))?;
    }
    dry_run(call, account, &cmd, ctx)
        .await
        .map_err(|e| call.refuse(e))?;
    let meta = ExecMeta {
        via: Via::Web,
        session: call.caller.session,
        agent: call.caller.agent,
        op: OpName(call.spec.name),
        request: call.digest,
        step_up: proof,
        pending: None,
        second_tenant_admin: None,
    };
    call.ports
        .engine()
        .execute(cmd, ctx, meta)
        .await
        .map_err(|e| call.refuse(exec_failed(e)))
}

/// `roles.grant` to the caller's own account (SoD-07, Daniel 2026-11-15):
/// the grant is recorded as awaiting a second tenant admin's approval,
/// and the reply names the id the approval takes.
///
/// Every rule of the grant but SoD-07 is judged first: the dry run runs
/// the grant as if another current tenant admin had approved it. A sole
/// tenant admin has no one to approve it, so SoD-07 refuses at once. The
/// request then passes its own tenant rules and the step-up of the role
/// grant (I-78), and is appended.
pub(super) async fn request_self_grant<P: Seams>(
    call: &Call<'_, P>,
    account: AccountId,
    cmd: Command,
    g: SelfGrant,
) -> Result<OpResult, ApiError> {
    if call.caller.via() != Via::Web {
        return Err(call.refuse(ApiError::refused(ErrorCode::NotExposed, "I-85")));
    }
    let (_, ts) = admin(call)?;
    let Some(other) = ts.admins().iter().copied().find(|a| *a != account) else {
        return Err(call.refuse(ApiError::refused(ErrorCode::Refused, "SoD-07")));
    };
    let mut trial = cmd;
    if let Command::Core(fstp_domain::Command::GrantRole { second_admin, .. }) = &mut trial {
        *second_admin = Some(other);
    }
    let command_id = CommandId::from_bytes(call.draw().map_err(|e| call.refuse(e))?.to_be_bytes());
    let ctx = fstp_domain::Ctx {
        second_tenant_admin: Some(other),
        ..call.ctx(account, &trial, Via::Web, command_id)
    };
    dry_run(call, account, &trial, ctx)
        .await
        .map_err(|e| call.refuse(e))?;
    let request = ApprovalId::from_raw(call.draw().map_err(|e| call.refuse(e))?);
    let tenant_cmd = TenantCommand::RequestSelfGrant {
        request,
        grant: g.grant,
        start: g.start,
        end: g.end,
    };
    let probe = Command::Tenant(TenantRequest::new(tenant_cmd.clone()));
    let probe_ctx = call.ctx(account, &probe, Via::Web, command_id);
    if let Command::Tenant(r) = &probe {
        precheck_tenant(&call.state, r, account, &probe_ctx)
            .map_err(|e| call.refuse(precheck_error(e)))?;
    }
    let proof = match stepped_up(call).await? {
        Ok(p) => p,
        Err(ask) => return Ok(ask),
    };
    let seq = run_tenant(call, account, tenant_cmd, Some(proof)).await?;
    Ok(OpResult::Done {
        body: ReadModel::Created(vec![("approval", request.raw())]),
        seq: Some(seq),
    })
}

/// `admin.approve_self_grant` (SoD-07, Daniel 2026-11-15): a second
/// tenant admin approves the self-grant awaiting approval under the id
/// of the route.
///
/// The order follows the reference of design section 8.3: the caller
/// must be a tenant admin while a second one exists, which a sole admin
/// is not (SoD-07, an actor refusal). For a pending record the tenant
/// rules run next, so the grantee approving their own grant, or a second
/// approval, is refused under SoD-07 before any step-up. Then the
/// step-up (I-78). An id that names no pending grant is refused under
/// `Input` only after the step-up, so the answer to an unknown id needs
/// the same proof as an approval.
async fn approve_self_grant<P: Seams>(
    call: &Call<'_, P>,
    op: &Op,
    account: AccountId,
    ts: &TenantState,
) -> Result<OpResult, ApiError> {
    let Some(id) = crate::forms::id_param(&op.request, "approval") else {
        return Err(call.refuse(ApiError::bad_request(crate::forms::REQUEST_RULE)));
    };
    if !ts.admins().iter().any(|a| *a != account) {
        return Err(call.refuse(ApiError::refused(ErrorCode::Refused, "SoD-07")));
    }
    let approval = ApprovalId::from_raw(id);
    let Some(pending) = ts.pending_self_grants().get(&approval).copied() else {
        if let Err(ask) = stepped_up(call).await? {
            return Ok(ask);
        }
        let e = if ts.approvals().contains_key(&approval) {
            tenant_error(TenantRefusal::ApprovalTaken)
        } else {
            ApiError::refused(ErrorCode::NotFound, "Input")
        };
        return Err(call.refuse(e));
    };
    let cmd = TenantCommand::ApproveSelfGrant {
        approval,
        grant: pending.grant,
    };
    let probe = Command::Tenant(TenantRequest::new(cmd.clone()));
    let probe_ctx = call.ctx(account, &probe, Via::Web, CommandId::from_bytes([0; 16]));
    if let Command::Tenant(r) = &probe {
        precheck_tenant(&call.state, r, account, &probe_ctx)
            .map_err(|e| call.refuse(precheck_error(e)))?;
    }
    let proof = match stepped_up(call).await? {
        Ok(p) => p,
        Err(ask) => return Ok(ask),
    };
    let seq = run_tenant(call, account, cmd, Some(proof)).await?;
    Ok(OpResult::Done {
        body: ReadModel::Accepted,
        seq: Some(seq),
    })
}
