//! The tenant operations: their strict request decoders and their read
//! models (M4 design sections 2.2 J0, 3.5 and 3.7, lane m4tenant).
//!
//! # Requests
//!
//! The bodies are those the onboarding pages send (`web/src/onboarding`):
//!
//! - `tenant.get_step` names a step in its path. A name no onboarding step
//!   has is refused, so no read model is built for it.
//! - `tenant.save_step` takes `{base, values}`. `base` is the tenant
//!   revision as a canonical decimal string. `values` is the step's values
//!   in the `fstp-tenant` codec form, except that the data protection
//!   contact is the free text itself. Dispatch stores the text and puts
//!   its reference in the values (design 3.7 step 1).
//! - Each `tenant.set_*` takes `{value}`, the setting in the codec form of
//!   its parameter.
//! - `tenant.set_guide_notice` takes `{privacy_statement_url, summary}`,
//!   the tenant's override of the Guide's data protection texts
//!   (R-GA-01). Dispatch stores the summary as a public text only once
//!   the command is admitted, as it stores the data protection contact.
//! - `tenant.invite_admin` takes `{email}`.
//! - `tenant.complete` and `admin.approve_self_grant` take no member.
//! - `tenant.grant_signatory` takes `{account, role}`. A body that names
//!   a programme is refused, since a signatory binding is tenant-wide
//!   (NOTE 5). `tenant.end_signatory` names the role and the account in
//!   its path and takes no member.
//! - `tenant.request_activation` takes no member. Dispatch draws the
//!   request id. `tenant.approve_activation` takes `{request}`, the id the
//!   activation read shows (SoD-18).
//! - `tenant.branding.check` and `tenant.branding.set` take `{tokens}`,
//!   the token text of `fstp_brand::parse` (M9 lane B1, I-68). The check
//!   replies with the failing pairs of I-70 and saves nothing.
//! - `tenant.terminology.set` takes `{labels, voyage_on}` (M9 lane T1,
//!   I-72, O-55): the tenant pack labels and the Voyage switch.
//! - `tenant.set_mail_relay` takes `{host, credential, ca_pem}` (M6 lane
//!   L6-EGR, ADR-018). `host` is the relay host in lowercase, `credential`
//!   the name of the cell secret that holds the submission credential, and
//!   `ca_pem` a pinned CA as PEM text or the empty string for none.
//!   Dispatch stores the PEM as a public text only once the command is
//!   admitted. No port is taken: the relay is reached on port 465 only.
//!
//! Each body is checked by building the `fstp-tenant` codec text of its
//! command and decoding it with `fstp_tenant::decode_command`. So the
//! codec's rules hold here too: no JSON number anywhere (ADR-006), sets
//! strictly ascending, known names only, and no unknown or missing member.
//! Errors name no request content (R-NF-02).
//!
//! # Read models
//!
//! [`TenantView`] is the reply of the tenant reads and of a step save.
//! Saved values and settings are shown in the codec form, taken from the
//! codec's own encoding, so the page reads what it sends.

use fstp_access::{OpKind, OpSpec, TenantKind};
use fstp_domain::id::{AccountId, TextRef};
use fstp_json::{Object, Value};
use fstp_tenant::{
    Activation, ActivationRequestId, AgreementVersions, OnboardingStep, SettingValue,
    SignatoryRole, StepOutcome, StepStatus, StepValues, TenantCommand, TenantParam, TenantRecord,
    TenantRevision,
};

use crate::ApiError;
use crate::forms::REQUEST_RULE;

/// The longest data protection contact, in bytes (interim, pending
/// Daniel).
pub(crate) const CONTACT_LIMIT: usize = 2_000;

/// The longest email address, in bytes (RFC 5321 path limit).
pub(crate) const EMAIL_LIMIT: usize = 254;

fn bad() -> ApiError {
    ApiError::bad_request(REQUEST_RULE)
}

/// The step named by the path parameter of `request`.
fn step_param(request: &Object) -> Result<OnboardingStep, ApiError> {
    request
        .get("step")
        .and_then(Value::as_str)
        .and_then(OnboardingStep::from_name)
        .ok_or_else(bad)
}

/// The body members of `request`: every member but the route's
/// parameters.
fn body_members<'a>(spec: &OpSpec, request: &'a Object) -> Vec<&'a str> {
    let params = crate::forms::route_param_names(spec);
    request.keys().filter(|k| !params.contains(k)).collect()
}

/// Whether the body of `request` holds exactly `want`.
fn exactly(spec: &OpSpec, request: &Object, want: &[&str]) -> bool {
    let members = body_members(spec, request);
    members.len() == want.len() && want.iter().all(|w| members.contains(w))
}

/// The tenant parameter a `tenant.set_*` operation of `kind` changes.
const fn param_of(kind: TenantKind) -> Option<TenantParam> {
    use fstp_access::TenantParam as P;
    match kind {
        TenantKind::SetSetting(p) => Some(match p {
            P::P20 => TenantParam::P20,
            P::P69 => TenantParam::P69,
            P::P70 => TenantParam::P70,
            P::P71 => TenantParam::P71,
            P::P72 => TenantParam::P72,
            P::P74 => TenantParam::P74,
        }),
        _ => None,
    }
}

/// The strict decoder of a tenant operation's request, or `None` for an
/// operation that is not one. Fuzzed through `api_request_decode`.
pub(crate) fn check(spec: &OpSpec, request: &Object) -> Option<Result<(), ApiError>> {
    let ok = |b: bool| if b { Ok(()) } else { Err(bad()) };
    match (spec.name, spec.kind) {
        ("tenant.get_step", _) => {
            Some(step_param(request).and_then(|_| ok(exactly(spec, request, &[]))))
        }
        // M6 lane L6-API: clearing the mail relay takes no member.
        (CLEAR_MAIL_RELAY, _) => Some(ok(exactly(spec, request, &[]))),
        (_, OpKind::Tenant(kind)) => Some(match kind {
            TenantKind::SaveStep => {
                if exactly(spec, request, &["base", "values"]) {
                    save_request(request).map(|_| ())
                } else {
                    Err(bad())
                }
            }
            TenantKind::Complete | TenantKind::ApproveSelfGrant | TenantKind::RequestActivation => {
                ok(exactly(spec, request, &[]))
            }
            TenantKind::GrantSignatory => {
                if exactly(spec, request, &["account", "role"]) {
                    signatory_request(request).map(|_| ())
                } else {
                    Err(bad())
                }
            }
            TenantKind::EndSignatory => {
                if exactly(spec, request, &[]) {
                    signatory_request(request).map(|_| ())
                } else {
                    Err(bad())
                }
            }
            TenantKind::ApproveActivation => {
                if exactly(spec, request, &["request"]) {
                    activation_request(request).map(|_| ())
                } else {
                    Err(bad())
                }
            }
            TenantKind::InviteAdmin => {
                if exactly(spec, request, &["email"]) {
                    invite_email(request).map(|_| ())
                } else {
                    Err(bad())
                }
            }
            TenantKind::SetSetting(_) => {
                if exactly(spec, request, &["value"]) {
                    setting_request(request, kind).map(|_| ())
                } else {
                    Err(bad())
                }
            }
            TenantKind::SetGuideNotice => {
                if exactly(spec, request, &["privacy_statement_url", "summary"]) {
                    notice_request(request).map(|_| ())
                } else {
                    Err(bad())
                }
            }
            TenantKind::SetFundingDefaults => {
                if exactly(spec, request, &["contact", "name"]) {
                    funding_defaults_request(request).map(|_| ())
                } else {
                    Err(bad())
                }
            }
            TenantKind::SetLegalDetails => {
                if exactly(spec, request, &LEGAL_KEYS) {
                    legal_details_request(request).map(|_| ())
                } else {
                    Err(bad())
                }
            }
            TenantKind::SetMailRelay => {
                if exactly(spec, request, &["ca_pem", "credential", "host"]) {
                    mail_relay_request(request).map(|_| ())
                } else {
                    Err(bad())
                }
            }
            TenantKind::SetBranding | TenantKind::CheckBranding => {
                if exactly(spec, request, &["tokens"]) {
                    branding_request(request).map(|_| ())
                } else {
                    Err(bad())
                }
            }
            TenantKind::SetTerminology => {
                if exactly(spec, request, &["labels", "voyage_on"]) {
                    terminology_request(request).map(|_| ())
                } else {
                    Err(bad())
                }
            }
            // Daniel, 2026-11-15 (late): a copy or a save of a tenant
            // funder profile. Its text is judged against the fold in
            // dispatch, where the next version is known.
            TenantKind::SaveFunderProfile => {
                if profile_body_ok(spec, request) {
                    Ok(())
                } else {
                    Err(bad())
                }
            }
            // ADR-030: one slot and the image, or `null` to clear. The
            // image itself is judged in dispatch, under I-68.
            TenantKind::SetLogo => {
                if exactly(spec, request, &["image", "mode", "programme"]) {
                    logo_request(request).map(|_| ())
                } else {
                    Err(bad())
                }
            }
            // No operation of the registry has this kind: the inference
            // record has no route (design 3.5).
            TenantKind::RecordInferenceConfig => Err(bad()),
        }),
        _ => None,
    }
}

/// A decoded `tenant.save_step` request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SaveRequest {
    /// The revision the values were edited against.
    pub(crate) base: TenantRevision,
    /// The values. The data protection contact, if any, holds a
    /// placeholder reference with id 0 and the text's digest until
    /// dispatch stores the text.
    pub(crate) values: StepValues,
    /// The data protection contact as the tenant typed it.
    pub(crate) contact: Option<String>,
}

/// Whether `s` is a data protection contact the cell keeps: some text,
/// within [`CONTACT_LIMIT`], and no control character but a line break or
/// a tab.
fn contact_ok(s: &str) -> bool {
    !s.trim().is_empty()
        && s.len() <= CONTACT_LIMIT
        && s.chars().all(|c| !c.is_control() || c == '\n' || c == '\t')
}

/// The codec form of a text reference.
fn text_ref_json(r: &TextRef) -> Value {
    let mut o = Object::new();
    let _ = o.insert("digest", Value::String(hex(&r.digest().bytes())));
    let _ = o.insert("id", Value::String(r.id().raw().to_string()));
    Value::Object(o)
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Decodes `{codec}` with the tenant codec, through its canonical text.
fn decode_command(v: Value) -> Result<TenantCommand, ApiError> {
    let text = fstp_json::to_canonical(&v).map_err(|_| bad())?;
    fstp_tenant::decode_command(text.as_bytes()).map_err(|_| bad())
}

/// Decodes a `tenant.save_step` request.
pub(crate) fn save_request(request: &Object) -> Result<SaveRequest, ApiError> {
    let step = step_param(request)?;
    let base = request.get("base").cloned().ok_or_else(bad)?;
    let mut values = match request.get("values") {
        Some(Value::Object(o)) => o.clone(),
        _ => return Err(bad()),
    };
    let mut contact = None;
    if step == OnboardingStep::Organisation {
        let text = match values.get("data_protection_contact") {
            Some(Value::String(s)) if contact_ok(s) => s.clone(),
            _ => return Err(bad()),
        };
        let placeholder = crate::forms::text_ref(0, &text);
        let _ = values.insert("data_protection_contact", text_ref_json(&placeholder));
        contact = Some(text);
    }
    let mut cmd = Object::new();
    let _ = cmd.insert("base", base);
    let _ = cmd.insert("kind", Value::from("SaveStep"));
    let _ = cmd.insert("step", Value::from(step.name()));
    let _ = cmd.insert("values", Value::Object(values));
    match decode_command(Value::Object(cmd))? {
        TenantCommand::SaveStep { values, base } if values.step() == step => Ok(SaveRequest {
            base,
            values,
            contact,
        }),
        _ => Err(bad()),
    }
}

/// Decodes the value of a `tenant.set_*` request of `kind`.
pub(crate) fn setting_request(
    request: &Object,
    kind: TenantKind,
) -> Result<SettingValue, ApiError> {
    let param = param_of(kind).ok_or_else(bad)?;
    let value = request.get("value").cloned().ok_or_else(bad)?;
    let mut cmd = Object::new();
    let _ = cmd.insert("kind", Value::from("SetSetting"));
    let _ = cmd.insert("param", Value::from(param.param_id().spec_id()));
    let _ = cmd.insert("value", value);
    match decode_command(Value::Object(cmd))? {
        TenantCommand::SetSetting { value } if value.param() == param => Ok(value),
        _ => Err(bad()),
    }
}

/// The role and account of a `tenant.grant_signatory` body, or of the
/// path of a `tenant.end_signatory`, decoded with the tenant codec. The
/// role is a wire name such as `financial_signatory` (NOTE 5).
pub(crate) fn signatory_request(request: &Object) -> Result<(SignatoryRole, AccountId), ApiError> {
    let role = request.get("role").cloned().ok_or_else(bad)?;
    let account = request.get("account").cloned().ok_or_else(bad)?;
    let mut cmd = Object::new();
    let _ = cmd.insert("account", account);
    let _ = cmd.insert("kind", Value::from("GrantSignatory"));
    let _ = cmd.insert("role", role);
    match decode_command(Value::Object(cmd))? {
        TenantCommand::GrantSignatory { role, account } => Ok((role, account)),
        _ => Err(bad()),
    }
}

/// The request id of a `tenant.approve_activation` body, decoded with the
/// tenant codec (SoD-18).
/// The brand tokens of a `tenant.branding.*` body, by the strict rules of
/// `fstp_brand::from_value` (I-68). Errors name no request content.
pub(crate) fn branding_request(request: &Object) -> Result<fstp_brand::BrandTokens, ApiError> {
    let tokens = request.get("tokens").ok_or_else(bad)?;
    fstp_brand::from_value(tokens).map_err(|_| bad())
}

/// A decoded `tenant.branding.set_logo` request (ADR-030).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LogoRequest {
    /// The slot.
    pub(crate) slot: fstp_tenant::LogoSlot,
    /// The base64 text of the file, or `None` to clear the slot.
    pub(crate) image: Option<String>,
}

/// The slot and image of a `tenant.branding.set_logo` body:
/// `{image, mode, programme}`. `mode` is `light` or `dark`, `programme`
/// is `null` for the tenant or a programme id, and `image` is `null` or
/// a string no longer than the base64 of the largest logo. The file is
/// not read here. Errors name no request content.
pub(crate) fn logo_request(request: &Object) -> Result<LogoRequest, ApiError> {
    let mode = match request.get("mode").and_then(Value::as_str) {
        Some("light") => fstp_brand::ThemeMode::Light,
        Some("dark") => fstp_brand::ThemeMode::Dark,
        _ => return Err(bad()),
    };
    let owner = match request.get("programme") {
        Some(Value::Null) => fstp_tenant::LogoOwner::Tenant,
        Some(_) => fstp_tenant::LogoOwner::Programme(fstp_domain::id::ProgrammeId::from_raw(
            crate::forms::id_param(request, "programme").ok_or_else(bad)?,
        )),
        None => return Err(bad()),
    };
    let image = match request.get("image") {
        Some(Value::Null) => None,
        Some(Value::String(s)) if s.len() <= fstp_brand::image::MAX_BASE64_CHARS => Some(s.clone()),
        _ => return Err(bad()),
    };
    Ok(LogoRequest {
        slot: fstp_tenant::LogoSlot { owner, mode },
        image,
    })
}

/// The terminology of a `tenant.terminology.set` body: `{labels, voyage_on}`.
/// The labels pass `fstp_journey::vocab::Pack::new` with the tenant kind, so
/// a key outside the closed list or changed fixed wording is refused (I-72).
/// The digest is that of the pack's canonical file text.
pub(crate) fn terminology_request(request: &Object) -> Result<fstp_tenant::Terminology, ApiError> {
    use fstp_journey::vocab::{Pack, PackKind};
    let Some(Value::Object(raw)) = request.get("labels") else {
        return Err(bad());
    };
    let Some(Value::Bool(voyage_on)) = request.get("voyage_on") else {
        return Err(bad());
    };
    let mut labels = std::collections::BTreeMap::new();
    for (k, v) in raw.iter() {
        let Value::String(text) = v else {
            return Err(bad());
        };
        let _ = labels.insert(k.to_owned(), text.clone());
    }
    let pack = Pack::new(PackKind::Tenant, labels).map_err(|_| bad())?;
    let digest =
        fstp_domain::id::ContentDigest::from_bytes(fstp_crypto::sha256(pack.encode().as_bytes()));
    let labels = pack
        .labels()
        .map(|(k, t)| (k.to_owned(), t.to_owned()))
        .collect();
    Ok(fstp_tenant::Terminology {
        labels,
        voyage_on: *voyage_on,
        digest,
    })
}

pub(crate) fn activation_request(request: &Object) -> Result<ActivationRequestId, ApiError> {
    let id = request.get("request").cloned().ok_or_else(bad)?;
    let mut cmd = Object::new();
    let _ = cmd.insert("kind", Value::from("ApproveActivation"));
    let _ = cmd.insert("request", id);
    match decode_command(Value::Object(cmd))? {
        TenantCommand::ApproveActivation { request } => Ok(request),
        _ => Err(bad()),
    }
}

/// The email of a `tenant.invite_admin` request: text with one `@`
/// between a local part and a domain, no space and no control character,
/// within [`EMAIL_LIMIT`].
pub(crate) fn invite_email(request: &Object) -> Result<String, ApiError> {
    let Some(Value::String(s)) = request.get("email") else {
        return Err(bad());
    };
    let shape = match s.split_once('@') {
        Some((local, domain)) => !local.is_empty() && !domain.is_empty() && !domain.contains('@'),
        None => false,
    };
    let clean = s.chars().all(|c| !c.is_control() && !c.is_whitespace());
    if shape && clean && s.len() <= EMAIL_LIMIT {
        Ok(s.clone())
    } else {
        Err(bad())
    }
}

/// The longest privacy statement address a request may carry, in bytes.
/// The tenant core checks the address itself (`fstp_tenant::decide`).
pub(crate) const ADDRESS_LIMIT: usize = 2_048;

/// A decoded `tenant.set_guide_notice` request (R-GA-01).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct NoticeRequest {
    /// The data protection summary as the tenant typed it.
    pub(crate) summary: String,
    /// The privacy statement address. Only its length is checked here,
    /// so a non-`https:` address reaches the tenant core, which refuses
    /// it naming R-GA-01.
    pub(crate) privacy_statement_url: String,
}

impl NoticeRequest {
    /// The command, with the summary referenced by `summary`.
    pub(crate) fn command(&self, summary: TextRef) -> TenantCommand {
        TenantCommand::SetGuideNotice {
            notice: Some(fstp_tenant::GuideNoticeOverride {
                summary,
                privacy_statement_url: self.privacy_statement_url.clone(),
            }),
        }
    }
}

/// Decodes a `tenant.set_guide_notice` request: `{privacy_statement_url,
/// summary}`, both strings. The summary follows the rule of a data
/// protection contact ([`CONTACT_LIMIT`]).
pub(crate) fn notice_request(request: &Object) -> Result<NoticeRequest, ApiError> {
    let (Some(Value::String(summary)), Some(Value::String(url))) =
        (request.get("summary"), request.get("privacy_statement_url"))
    else {
        return Err(bad());
    };
    if !contact_ok(summary) || url.is_empty() || url.len() > ADDRESS_LIMIT {
        return Err(bad());
    }
    Ok(NoticeRequest {
        summary: summary.clone(),
        privacy_statement_url: url.clone(),
    })
}

/// The members of a `tenant.set_legal_details` body: every field key.
const LEGAL_KEYS: [&str; 12] = fstp_brand::legal::LegalField::KEYS;

/// Decodes a `tenant.set_legal_details` request (ADR-037): one string
/// per field key, an empty string for an unset field, each set value
/// plain text of at most 300 bytes (I-68). Surrounding white space is
/// trimmed. The error names no request content.
pub(crate) fn legal_details_request(
    request: &Object,
) -> Result<fstp_brand::legal::LegalDetails, ApiError> {
    let mut pairs = Vec::with_capacity(LEGAL_KEYS.len());
    for k in LEGAL_KEYS {
        let Some(Value::String(v)) = request.get(k) else {
            return Err(bad());
        };
        pairs.push((k, v.trim()));
    }
    fstp_brand::legal::LegalDetails::from_pairs(&pairs).ok_or_else(bad)
}

/// Decodes a `tenant.set_funding_defaults` request (ADR-034):
/// `{contact, name}`, both plain text of at most 200 bytes (I-68). The
/// error names no request content.
pub(crate) fn funding_defaults_request(
    request: &Object,
) -> Result<fstp_brand::funding::FundingDefaults, ApiError> {
    let (Some(Value::String(name)), Some(Value::String(contact))) =
        (request.get("name"), request.get("contact"))
    else {
        return Err(bad());
    };
    fstp_brand::funding::FundingDefaults::new(name, contact).ok_or_else(bad)
}

/// The operation that clears the mail relay (M6 lane L6-API). It shares
/// the kind of `tenant.set_mail_relay`, with no body, and records the
/// relay as unset.
pub(crate) const CLEAR_MAIL_RELAY: &str = "tenant.clear_mail_relay";

/// The longest pinned CA a `tenant.set_mail_relay` request may carry, in
/// bytes (interim, pending Daniel).
pub(crate) const CA_PEM_LIMIT: usize = 16 * 1024;

/// A decoded `tenant.set_mail_relay` request (ADR-018).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MailRelayRequest {
    /// The relay host. The tenant core checks that it is a fully
    /// qualified host name and not a CrabNebula host.
    pub(crate) host: fstp_tenant::DomainName,
    /// The name of the cell secret that holds the credential.
    pub(crate) credential: fstp_tenant::Token,
    /// The pinned CA as PEM text, if any.
    pub(crate) ca_pem: Option<String>,
}

impl MailRelayRequest {
    /// The command, with the pinned CA referenced by `ca`.
    pub(crate) fn command(&self, ca: Option<TextRef>) -> TenantCommand {
        TenantCommand::SetMailRelay {
            relay: Some(fstp_tenant::MailRelay {
                host: self.host.clone(),
                credential: self.credential.clone(),
                ca,
            }),
        }
    }
}

/// Whether `pem` looks like PEM certificate text: within
/// [`CA_PEM_LIMIT`], printable ASCII and line breaks, starting with a
/// certificate header. `fstp-tls` parses it when the cell connects.
fn ca_pem_ok(pem: &str) -> bool {
    pem.len() <= CA_PEM_LIMIT
        && pem.starts_with("-----BEGIN CERTIFICATE-----")
        && pem
            .bytes()
            .all(|b| b.is_ascii_graphic() || matches!(b, b' ' | b'\r' | b'\n'))
}

/// Decodes a `tenant.set_mail_relay` request: `{host, credential,
/// ca_pem}`, all strings. An empty `ca_pem` pins no CA.
pub(crate) fn mail_relay_request(request: &Object) -> Result<MailRelayRequest, ApiError> {
    let (Some(Value::String(host)), Some(Value::String(credential)), Some(Value::String(pem))) = (
        request.get("host"),
        request.get("credential"),
        request.get("ca_pem"),
    ) else {
        return Err(bad());
    };
    let host = fstp_tenant::DomainName::new(host).ok_or_else(bad)?;
    let credential = fstp_tenant::Token::new(credential)
        .filter(|t| !t.is_empty())
        .ok_or_else(bad)?;
    let ca_pem = if pem.is_empty() {
        None
    } else if ca_pem_ok(pem) {
        Some(pem.clone())
    } else {
        return Err(bad());
    };
    Ok(MailRelayRequest {
        host,
        credential,
        ca_pem,
    })
}

// ---------------------------------------------------------------------------
// Read models
// ---------------------------------------------------------------------------

/// The reply of a tenant read or a step save.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TenantView {
    /// `tenant.get_step` and the reply of `tenant.save_step`.
    Step(StepView),
    /// `tenant.settings`.
    Settings(SettingsView),
    /// `tenant.list_admins`.
    Admins(crate::model::TenantAdmins),
    /// `tenant.list_signatories` (NOTE 5).
    Signatories(SignatoryList),
    /// `tenant.get_activation` (SoD-18).
    Activation(ActivationView),
    /// `tenant.branding.check` (M9 lane B1, I-70): the failing pairs.
    BrandingCheck(fstp_brand::PairSet),
}

/// One signatory binding as the onboarding pages read it: the account,
/// the role and the account's pseudonymous handle. A binding is
/// tenant-wide, so it names no programme (NOTE 5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignatoryRow {
    /// The account.
    pub account: AccountId,
    /// The role.
    pub role: SignatoryRole,
    /// The display handle from `Accounts::display_handle`.
    pub handle: crate::port::DisplayHandle,
}

/// `tenant.list_signatories`: the signatory bindings held now, by role
/// then account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignatoryList {
    rows: Vec<SignatoryRow>,
}

impl SignatoryList {
    /// The list of `rows`, by role then account, each binding once.
    pub(crate) fn new(rows: impl IntoIterator<Item = SignatoryRow>) -> SignatoryList {
        let mut rows: Vec<SignatoryRow> = rows.into_iter().collect();
        rows.sort_by_key(|r| (r.role, r.account));
        rows.dedup_by_key(|r| (r.role, r.account));
        SignatoryList { rows }
    }

    /// The rows.
    pub fn rows(&self) -> &[SignatoryRow] {
        &self.rows
    }
}

/// `tenant.get_activation`: the activation of the organisation (SoD-18).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ActivationView {
    pub(crate) state: Activation,
    pub(crate) onboarding_complete: bool,
}

/// The JSON of an activation: its state, its request and the requesting
/// and approving admins, each `null` where the state has none.
fn activation_json(a: Activation, o: &mut Object) {
    let id = |x: u128| Value::String(x.to_string());
    let (state, request, requested_by, approved_by) = match a {
        Activation::NotRequested => ("not_requested", None, None, None),
        Activation::Requested { request, by } => {
            ("requested", Some(request.raw()), Some(by.raw()), None)
        }
        Activation::Active {
            request,
            requested_by,
            approved_by,
        } => (
            "active",
            Some(request.raw()),
            Some(requested_by.raw()),
            Some(approved_by.raw()),
        ),
    };
    let _ = o.insert("state", Value::from(state));
    let _ = o.insert("request", request.map_or(Value::Null, id));
    let _ = o.insert("requested_by", requested_by.map_or(Value::Null, id));
    let _ = o.insert("approved_by", approved_by.map_or(Value::Null, id));
}

/// One onboarding step as the onboarding pages read it
/// (`web/src/onboarding/model.ts`, `readStep`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StepView {
    step: OnboardingStep,
    status: StepStatus,
    revision: TenantRevision,
    /// The latest saved values in the codec form, the data protection
    /// contact shown as its text.
    values: Option<Value>,
    outcome: Option<StepOutcome>,
    /// For the Agreements step of a SaaS cell: the versions the control
    /// plane recorded as accepted.
    accepted: Option<AgreementVersions>,
    pub(crate) dkim_selector: Option<String>,
    pub(crate) dns_records: Option<crate::port::DomainRecords>,
}

impl StepView {
    /// The view of `step`.
    pub(crate) fn new(
        step: OnboardingStep,
        status: StepStatus,
        revision: TenantRevision,
        values: Option<Value>,
        outcome: Option<StepOutcome>,
        accepted: Option<AgreementVersions>,
    ) -> StepView {
        StepView {
            step,
            status,
            revision,
            values,
            outcome,
            accepted,
            dkim_selector: None,
            dns_records: None,
        }
    }
}

/// The tenant settings, each in the codec form of its parameter. P-20 is
/// `null` while no tenant admin has chosen it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SettingsView {
    members: Vec<(&'static str, Value)>,
}

/// The codec spelling of a step status.
const fn status_name(s: StepStatus) -> &'static str {
    match s {
        StepStatus::Locked => "locked",
        StepStatus::Open => "open",
        StepStatus::Saved => "saved",
        StepStatus::Validated => "validated",
        StepStatus::Skipped => "skipped",
        StepStatus::Unavailable { .. } => "unavailable",
    }
}

/// The member `name` of the codec encoding of `record`.
fn codec_member(record: &TenantRecord, name: &str) -> Option<Value> {
    let bytes = fstp_tenant::encode_record(record).ok()?;
    match fstp_json::parse(&bytes).ok()? {
        Value::Object(mut o) => o.remove(name),
        _ => None,
    }
}

/// The codec form of saved `values`, from the codec's own encoding. A
/// data protection contact shows as `contact`, its text.
pub(crate) fn values_json(values: &StepValues, contact: Option<&str>) -> Option<Value> {
    let record = TenantRecord::StepSaved {
        values: values.clone(),
        by: AccountId::from_raw(0),
        outcome: StepOutcome::Validated,
    };
    let mut v = codec_member(&record, "values")?;
    if let (Some(text), Value::Object(o)) = (contact, &mut v) {
        let _ = o.insert("data_protection_contact", Value::from(text));
    }
    Some(v)
}

/// The codec spelling of a save outcome, such as `"validated"` or
/// `"too_few_admins"`.
pub(crate) fn outcome_name(outcome: StepOutcome) -> Option<String> {
    let record = TenantRecord::StepSaved {
        values: StepValues::Branding {
            package: fstp_tenant::BrandingPackage::Default,
        },
        by: AccountId::from_raw(0),
        outcome,
    };
    codec_member(&record, "outcome").and_then(|v| v.as_str().map(str::to_owned))
}

/// The codec form of one setting value.
fn setting_json(value: &SettingValue) -> Option<Value> {
    let record = TenantRecord::SettingChanged {
        value: value.clone(),
        by: AccountId::from_raw(0),
    };
    codec_member(&record, "value")
}

impl SettingsView {
    /// The view of `s`. `None` when a value has no codec form, which a
    /// folded setting always has.
    pub(crate) fn of(s: &fstp_tenant::TenantSettings) -> Option<SettingsView> {
        let p20 = match s.p20 {
            Some(m) => setting_json(&SettingValue::P20(m))?,
            None => Value::Null,
        };
        Some(SettingsView {
            members: vec![
                ("p20", p20),
                ("p69", setting_json(&SettingValue::P69(s.p69.clone()))?),
                ("p70", setting_json(&SettingValue::P70(s.p70.clone()))?),
                ("p71", setting_json(&SettingValue::P71 { us: s.p71_us })?),
                (
                    "p72",
                    setting_json(&SettingValue::P72 {
                        idle_us: s.p72_idle_us,
                        absolute_us: s.p72_absolute_us,
                    })?,
                ),
                ("p74", setting_json(&SettingValue::P74(s.p74.clone()))?),
            ],
        })
    }
}

fn agreements_json(a: AgreementVersions) -> Value {
    let mut o = Object::new();
    let _ = o.insert("dpa", Value::String(a.dpa.to_string()));
    let _ = o.insert("saas_terms", Value::String(a.saas_terms.to_string()));
    let _ = o.insert(
        "sub_processors",
        Value::String(a.sub_processors.to_string()),
    );
    Value::Object(o)
}

fn txt_check_json(check: &crate::port::TxtCheck) -> Value {
    use crate::port::TxtCheck;
    let (status, observed): (&str, &[String]) = match check {
        TxtCheck::Found(values) => ("found", values),
        TxtCheck::NotFound => ("not_found", &[]),
        TxtCheck::WrongValue(values) => ("wrong_value", values),
        TxtCheck::Unchecked => ("unchecked", &[]),
    };
    let mut row = Object::new();
    let _ = row.insert("status", Value::from(status));
    let _ = row.insert(
        "observed",
        Value::Array(observed.iter().cloned().map(Value::String).collect()),
    );
    Value::Object(row)
}

impl fstp_json::ToJson for TenantView {
    fn to_json(&self) -> Value {
        let mut o = Object::new();
        match self {
            TenantView::Step(v) => {
                let _ = o.insert("step", Value::from(v.step.name()));
                let _ = o.insert("status", Value::from(status_name(v.status)));
                let _ = o.insert("revision", Value::String(v.revision.raw().to_string()));
                let _ = o.insert("values", v.values.clone().unwrap_or(Value::Null));
                if let Some(selector) = &v.dkim_selector {
                    let _ = o.insert("dkim_selector", Value::from(selector.as_str()));
                }
                if let Some(records) = &v.dns_records {
                    let mut dns = Object::new();
                    for (name, row) in [
                        ("spf", &records.spf),
                        ("dkim", &records.dkim),
                        ("dmarc", &records.dmarc),
                    ] {
                        let _ = dns.insert(name, txt_check_json(row));
                    }
                    let _ = o.insert("dns_records", Value::Object(dns));
                }
                let outcome = v
                    .outcome
                    .and_then(outcome_name)
                    .map_or(Value::Null, Value::String);
                let _ = o.insert("outcome", outcome);
                let _ = o.insert("accepted", v.accepted.map_or(Value::Null, agreements_json));
            }
            TenantView::Settings(s) => {
                for (k, v) in &s.members {
                    let _ = o.insert(*k, v.clone());
                }
            }
            TenantView::Admins(list) => return fstp_json::ToJson::to_json(list),
            TenantView::Signatories(list) => {
                let rows: Vec<Value> = list
                    .rows
                    .iter()
                    .map(|r| {
                        let mut row = Object::new();
                        let _ = row.insert("account", Value::String(r.account.raw().to_string()));
                        let _ = row.insert("role", Value::from(r.role.name()));
                        let _ = row.insert("handle", Value::from(r.handle.0.as_str()));
                        Value::Object(row)
                    })
                    .collect();
                let _ = o.insert("signatories", Value::from(rows));
            }
            TenantView::Activation(view) => {
                activation_json(view.state, &mut o);
                let _ = o.insert("onboarding_complete", Value::Bool(view.onboarding_complete));
            }
            TenantView::BrandingCheck(failing) => {
                let names: Vec<Value> = failing.iter().map(|p| Value::String(p.name())).collect();
                let _ = o.insert("accepted", Value::Bool(failing.is_empty()));
                let _ = o.insert("failing", Value::from(names));
            }
        }
        Value::Object(o)
    }
}

/// One view of each kind, with every optional member set somewhere: a
/// step view of each step and status with saved values and an outcome,
/// the Agreements step with the recorded versions, and the settings at
/// their defaults and changed. The reply shape test of `model.rs` checks
/// each against its operation's shape (TH-26).
#[cfg(test)]
pub(crate) fn samples() -> Vec<TenantView> {
    use std::collections::BTreeSet;

    use fstp_domain::id::{ContentDigest, TextId};
    use fstp_domain::roles::Role;
    use fstp_tenant::{
        BankInterface, BrandingPackage, DomainName, InferenceDefault, LoginMethod, McpSettings,
        Milestone, PaymentMode, RpMode, StepFailure, Token, VerifyMethod,
    };

    let a = |n: u128| AccountId::from_raw(n);
    let token = |s: &str| Token::new(s).unwrap_or_else(|| panic!("token {s}"));
    let domain = |s: &str| DomainName::new(s).unwrap_or_else(|| panic!("domain {s}"));
    let all = [
        StepValues::Organisation {
            data_protection_contact: TextRef::new(
                TextId::from_raw(1),
                ContentDigest::from_bytes([1; 32]),
            ),
            signatories: [a(1), a(2)].into_iter().collect(),
        },
        StepValues::Agreements {
            saas_terms: 1,
            dpa: 2,
            sub_processors: 3,
        },
        StepValues::Branding {
            package: BrandingPackage::WhiteLabel,
        },
        StepValues::DomainsAndEmail {
            sending_domain: domain("mail.e2e.invalid"),
        },
        StepValues::Identity {
            p18: VerifyMethod::ALL.into_iter().collect(),
            p45: RpMode::CrabNebulaIntermediary,
        },
        StepValues::Inference(InferenceDefault {
            provider: token("placeholder"),
            primary: token("placeholder-model"),
            fallbacks: vec![token("placeholder-fallback")],
        }),
        StepValues::Payments {
            bank_interface: BankInterface::Connect,
        },
        StepValues::Channels {
            matrix_homeserver: Some(domain("matrix.e2e.invalid")),
            whatsapp: true,
        },
        StepValues::Administrators {
            admins: [a(1), a(2)].into_iter().collect(),
        },
    ];
    let statuses = [
        StepStatus::Locked,
        StepStatus::Open,
        StepStatus::Saved,
        StepStatus::Validated,
        StepStatus::Skipped,
        StepStatus::Unavailable {
            milestone: Milestone::M6,
        },
    ];
    let outcomes = [
        StepOutcome::Validated,
        StepOutcome::Failed(StepFailure::InvalidValues),
        StepOutcome::Failed(StepFailure::ProbeFailed),
        StepOutcome::Failed(StepFailure::ProberAbsent),
        StepOutcome::Failed(StepFailure::TooFewAdmins),
        StepOutcome::Failed(StepFailure::NoFinancialSignatory),
        StepOutcome::Failed(StepFailure::NoLegalSignatory),
        StepOutcome::Failed(StepFailure::AgreementsNotRecorded),
        StepOutcome::Failed(StepFailure::PaymentModeUnset),
        StepOutcome::Failed(StepFailure::Unavailable(Milestone::M5)),
        StepOutcome::Failed(StepFailure::Unavailable(Milestone::M6)),
        StepOutcome::Failed(StepFailure::Unavailable(Milestone::M8)),
        StepOutcome::Failed(StepFailure::Unavailable(Milestone::M9)),
    ];
    let mut out = Vec::new();
    let paired = all
        .iter()
        .zip(statuses.iter().cycle())
        .zip(outcomes.iter().cycle());
    for ((values, status), outcome) in paired {
        let step = values.step();
        let contact = (step == OnboardingStep::Organisation).then_some("Synthetic contact.");
        let accepted = (step == OnboardingStep::Agreements).then_some(AgreementVersions {
            saas_terms: 1,
            dpa: 1,
            sub_processors: 1,
        });
        let mut view = StepView::new(
            step,
            *status,
            TenantRevision::from_raw(7),
            values_json(values, contact),
            Some(*outcome),
            accepted,
        );
        if step == OnboardingStep::DomainsAndEmail {
            use crate::port::{DomainRecords, TxtCheck};
            view.dkim_selector = Some("relay".into());
            view.dns_records = Some(DomainRecords {
                spf: TxtCheck::Found(vec!["v=spf1 -all".into()]),
                dkim: TxtCheck::NotFound,
                dmarc: TxtCheck::WrongValue(vec!["v=DMARC1; p=invalid".into()]),
            });
        }
        out.push(TenantView::Step(view));
    }
    for status in statuses {
        out.push(TenantView::Step(StepView::new(
            OnboardingStep::Branding,
            status,
            TenantRevision::GENESIS,
            None,
            None,
            None,
        )));
    }
    for outcome in outcomes {
        out.push(TenantView::Step(StepView::new(
            OnboardingStep::Branding,
            StepStatus::Saved,
            TenantRevision::from_raw(1),
            values_json(
                &StepValues::Branding {
                    package: BrandingPackage::Default,
                },
                None,
            ),
            Some(outcome),
            None,
        )));
    }
    let defaults = fstp_tenant::TenantSettings::spec_defaults();
    let mut changed = defaults.clone();
    changed.p20 = Some(PaymentMode::Execution);
    changed.p70 = LoginMethod::ALL.into_iter().collect();
    changed.p74 = McpSettings {
        enabled: false,
        roles: Some(
            [Role::Applicant, Role::ProgrammeManager]
                .into_iter()
                .collect(),
        ),
        public_tools: false,
    };
    let mut none = defaults.clone();
    none.p74.roles = Some(BTreeSet::new());
    for s in [defaults, changed, none] {
        if let Some(v) = SettingsView::of(&s) {
            out.push(TenantView::Settings(v));
        }
    }
    let row = |n: u128, role| SignatoryRow {
        account: a(n),
        role,
        handle: crate::port::DisplayHandle(format!("signatory-{n}")),
    };
    out.push(TenantView::Signatories(SignatoryList::new([])));
    out.push(TenantView::Signatories(SignatoryList::new([
        row(2, SignatoryRole::Legal),
        row(2, SignatoryRole::Financial),
        row(3, SignatoryRole::Financial),
    ])));
    let request = fstp_tenant::ActivationRequestId::from_raw(9);
    for activation in [
        Activation::NotRequested,
        Activation::Requested { request, by: a(1) },
        Activation::Active {
            request,
            requested_by: a(1),
            approved_by: a(2),
        },
    ] {
        out.push(TenantView::Activation(ActivationView {
            state: activation,
            onboarding_complete: true,
        }));
    }
    out.push(TenantView::BrandingCheck(fstp_brand::PairSet::EMPTY));
    out.push(TenantView::BrandingCheck(
        fstp_brand::Pair::ALL
            .into_iter()
            .fold(fstp_brand::PairSet::EMPTY, fstp_brand::PairSet::with),
    ));
    out
}

// ---------------------------------------------------------------------------
// Tenant copies of funder profiles (Daniel, 2026-11-15 late)
// ---------------------------------------------------------------------------

/// The operation that copies a profile version into a tenant-owned
/// profile. It shares its kind with `tenant.funder_profile.save`.
pub(crate) const COPY_FUNDER_PROFILE: &str = "tenant.funder_profile.copy";

/// The body check of a profile copy or save: `{from_profile,
/// from_version, id}` for a copy, `{id, profile}` for a save, with a
/// tenant id and a profile object.
fn profile_body_ok(spec: &OpSpec, request: &Object) -> bool {
    let id_ok = request
        .get("id")
        .and_then(Value::as_str)
        .is_some_and(fstp_tenant::TenantProfile::is_tenant_id);
    if spec.name == COPY_FUNDER_PROFILE {
        exactly(spec, request, &["from_profile", "from_version", "id"])
            && id_ok
            && request
                .get("from_profile")
                .and_then(Value::as_str)
                .is_some_and(|p| {
                    !p.is_empty()
                        && p.len() <= 40
                        && p.bytes()
                            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                })
            && request
                .get("from_version")
                .and_then(Value::as_str)
                .and_then(crate::forms::canonical_id)
                .is_some_and(|n| (1..=u128::from(u16::MAX)).contains(&n))
    } else {
        exactly(spec, request, &["id", "profile"])
            && id_ok
            && matches!(request.get("profile"), Some(Value::Object(_)))
    }
}

/// The profile version a copy or save of `request` records, against the
/// tenant fold `ts` (Daniel, 2026-11-15 late):
///
/// - a copy takes the text of a shipped version, or of a tenant version,
///   and becomes version 1 of the new id, naming its source;
/// - a save takes the edited profile object and becomes the next version
///   of its id;
/// - in both, the `id` and `version` members are set to the new id and
///   version, the text is written canonically, and it must pass the
///   fuzzed funder profile parser (R-RP-01, I-44: every field names a
///   ledger fold).
pub(crate) fn funder_profile_request(
    spec: &OpSpec,
    request: &Object,
    ts: &fstp_tenant::TenantState,
) -> Result<fstp_tenant::TenantProfile, ApiError> {
    if !profile_body_ok(spec, request) {
        return Err(bad());
    }
    let id = request.get("id").and_then(Value::as_str).ok_or_else(bad)?;
    let next = ts
        .latest_funder_profile(id)
        .map_or(Some(1), |p| p.version.checked_add(1))
        .ok_or_else(bad)?;
    let (mut value, source) = if spec.name == COPY_FUNDER_PROFILE {
        let from = request
            .get("from_profile")
            .and_then(Value::as_str)
            .ok_or_else(bad)?;
        let from_version = request
            .get("from_version")
            .and_then(Value::as_str)
            .and_then(crate::forms::canonical_id)
            .and_then(|n| u16::try_from(n).ok())
            .ok_or_else(bad)?;
        let text: Vec<u8> = match fstp_report::profile::shipped_text(from, from_version) {
            Some(b) => b.to_vec(),
            None => ts
                .funder_profile(from, from_version)
                .map(|p| p.text.as_bytes().to_vec())
                .ok_or_else(|| ApiError::refused(crate::ErrorCode::NotFound, "R-RP-01"))?,
        };
        let v = fstp_json::parse(&text).map_err(|_| bad())?;
        (v, Some((from.to_owned(), from_version)))
    } else {
        (request.get("profile").cloned().ok_or_else(bad)?, None)
    };
    let Value::Object(o) = &mut value else {
        return Err(bad());
    };
    // A profile's template and wording refs live under its own id, so
    // they move from the id the text named to the new one.
    if let Some(from) = o.get("id").and_then(Value::as_str).map(str::to_owned) {
        rebase_refs(o, &from, id);
    }
    let _ = o.insert("id", Value::from(id));
    let _ = o.insert("version", Value::from(u64::from(next)));
    let text = fstp_json::to_canonical(&value).map_err(|_| bad())?;
    if text.len() > fstp_tenant::MAX_TENANT_PROFILE_BYTES {
        return Err(bad());
    }
    fstp_report::profile::parse_profile(text.as_bytes())
        .map_err(|_| ApiError::refused(crate::ErrorCode::Refused, "R-RP-01"))?;
    let digest = fstp_domain::id::ContentDigest::from_bytes(fstp_crypto::sha256(text.as_bytes()));
    Ok(fstp_tenant::TenantProfile {
        id: id.to_owned(),
        version: next,
        text,
        digest,
        source,
    })
}

/// Moves every template ref and wording ref of the profile object `o`
/// from under `from/` to under `to/`. Other members are left as they are,
/// and the parser judges the result.
fn rebase_refs(o: &mut Object, from: &str, to: &str) {
    let old = format!("{from}/");
    let rebase = |v: &mut Value| {
        if let Value::String(s) = v
            && let Some(rest) = s.strip_prefix(&old)
        {
            *s = format!("{to}/{rest}");
        }
    };
    if let Some(Value::Array(outputs)) = o.get_mut("outputs") {
        for out in outputs.iter_mut() {
            if let Value::Object(x) = out
                && let Some(t) = x.get_mut("template")
            {
                rebase(t);
            }
        }
    }
    if let Some(Value::Array(elements)) = o.get_mut("visibility_elements") {
        for e in elements.iter_mut() {
            if let Value::Object(x) = e
                && let Some(Value::Object(w)) = x.get_mut("wording")
                && let Some(r) = w.get_mut("ref")
            {
                rebase(r);
            }
        }
    }
}

/// The funder profile the P-53 value `p53` pins: a shipped version, else a
/// version the tenant owns (Daniel, 2026-11-15 late: "A programme pins
/// one, as today").
pub(crate) fn profile_for_p53(
    state: &fstp_engine::EngineState,
    p53: &str,
) -> Result<fstp_report::FunderProfile, fstp_report::ProfileError> {
    let ts = state.tenant.state();
    fstp_report::profile::for_p53_with(p53, |id, v| {
        ts.and_then(|t| t.funder_profile(id, v))
            .map(|p| p.text.as_str())
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    /// R-TN-01: every save outcome has its codec spelling, and an outcome
    /// read back names the outcome the codec wrote.
    #[test]
    fn r_tn_01_outcome_names_are_the_codec_spellings() {
        assert_eq!(
            outcome_name(StepOutcome::Validated).as_deref(),
            Some("validated")
        );
        assert_eq!(
            outcome_name(StepOutcome::Failed(fstp_tenant::StepFailure::TooFewAdmins)).as_deref(),
            Some("too_few_admins")
        );
    }

    /// R-LG-03: the settings view shows the spec defaults in the codec
    /// form, with P-20 unset.
    #[test]
    fn r_lg_03_settings_view_shows_the_defaults_in_codec_form() {
        let view = SettingsView::of(&fstp_tenant::TenantSettings::spec_defaults()).unwrap();
        let v = fstp_json::ToJson::to_json(&TenantView::Settings(view));
        let text = fstp_json::to_canonical(&v).unwrap();
        assert_eq!(
            text,
            r#"{"p20":null,"p69":"CC-BY-4.0","p70":["passkey"],"p71":"300000000","p72":{"absolute_us":"43200000000","idle_us":"1800000000"},"p74":{"enabled":true,"public_tools":true,"roles":null}}"#
        );
    }
}
