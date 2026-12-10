//! `SessionsAdmin` and `Recovery` over the cell's own sessions and
//! ceremonies (ADR-026 record of lane L5, R-LG-04, I-77, I-78, I-79).
//!
//! Each port runs the rule of the cell's `/auth` route it stands for:
//!
//! - `list` is `GET /auth/sessions`: the live rows of the account in
//!   `auth.session`, by the routes' own liveness rule.
//! - `end` is `DELETE /auth/sessions/{id}`: `EndSession` through the gate,
//!   decided with the account's live rows, for a live session of the
//!   account only. The API core passes no session of the caller, so the
//!   gate admits the command in the session it ends, which must be a live
//!   session of the caller's account. Interim, pending Daniel.
//! - `approve` is `POST /auth/recovery/{case}/approve`:
//!   `ApproveRecovery` through `gate::admit_api_command`, in the session of
//!   the API core's step-up, bound to its request digest (I-78). The
//!   holder then receives a fresh enrolment token by mail, as after the
//!   route's approval. The completion stays on the route, which ends every
//!   earlier session and agent grant (I-79, H-21).
//!
//! The passkey registration of `add_passkey` stays on `POST
//! /auth/passkeys`: its step-up is bound to the passkey digest of the
//! registration, not to the API core's request digest. The port refuses
//! it, pending Daniel.

use std::sync::Arc;

use fstp_api_core::port::{
    PasskeyRegistration, PortError, Recovery, RecoveryId, SessionId, SessionInfo, SessionsAdmin,
    StepUpProof,
};
use fstp_auth::SessionView;
use fstp_auth::session::SessionLogin;
use fstp_cell_core::gate::{self, Action};
use fstp_cell_core::{CellCommand, CellState, SessionRows};
use fstp_domain::id::AccountId;
use fstp_domain::time::Timestamp;
use fstp_rt::Runtime;

use super::session::POLICY;
use super::{Inner, login_method, session_bytes, session_id};
use crate::engine::VaultClient;
use crate::routes::{Backend, SessionRow};

fn session_rows(rows: &[SessionRow]) -> SessionRows {
    let logins = rows
        .iter()
        .filter_map(|r| {
            r.credential.as_ref().map(|c| SessionLogin {
                session: r.id,
                credential: c.clone(),
            })
        })
        .collect();
    SessionRows::new(rows.iter().map(SessionRow::view).collect(), logins)
}

/// The live sessions of `a` on `s`, by id, as `GET /auth/sessions` lists
/// them.
async fn live_rows<R: Runtime, V>(
    inner: &Inner<R, V>,
    s: &CellState,
    a: AccountId,
) -> Result<Vec<SessionRow>, PortError> {
    let read = async {
        inner
            .backend
            .sessions_of(a)
            .await
            .map_err(|_| PortError::Unavailable)
    };
    live_after(s, a, read, || inner.now()).await
}

/// The rows `read` returns that are live sessions of `a` on `s`, by id.
/// The clock is read after the rows (P-72), so a touch by a concurrent
/// request during the read is never ahead of it.
async fn live_after(
    s: &CellState,
    a: AccountId,
    read: impl Future<Output = Result<Vec<SessionRow>, PortError>>,
    clock: impl FnOnce() -> Timestamp,
) -> Result<Vec<SessionRow>, PortError> {
    let mut rows = read.await?;
    let now = clock();
    let holdings = crate::routes::holds(s, a, now);
    rows.retain(|r| r.account == a && crate::routes::live_session(s, r, holdings, now));
    rows.sort_by_key(|r| r.id);
    Ok(rows)
}

/// The sessions admin port.
pub(crate) struct CellSessionsAdmin<R: Runtime, V>(pub(super) Arc<Inner<R, V>>);

impl<R: Runtime, V: VaultClient> SessionsAdmin for CellSessionsAdmin<R, V> {
    async fn list(&self, a: AccountId) -> Result<Vec<SessionInfo>, PortError> {
        let s = self.0.engine.state();
        Ok(live_rows(&self.0, &s, a)
            .await?
            .iter()
            .map(|r| SessionInfo {
                session: session_id(r.id),
                method: login_method(r.method),
                started: r.started,
            })
            .collect())
    }

    async fn end(&self, a: AccountId, s: SessionId) -> Result<(), PortError> {
        let id = session_bytes(s);
        let state = self.0.engine.state();
        let rows = live_rows(&self.0, &state, a).await?;
        let views: Vec<SessionView> = rows.iter().map(SessionRow::view).collect();
        // R-LG-04: only the session's own account ends it.
        if !fstp_auth::session::may_end_session(&views, a, id) {
            return Err(PortError::Refused);
        }
        let row = rows.iter().find(|r| r.id == id).ok_or(PortError::Refused)?;
        let command = CellCommand::Auth(fstp_auth::AuthCommand::EndSession { session: id });
        let command_id = fstp_crypto::random_array::<16>().map_err(|_| PortError::Unavailable)?;
        let admitted = gate::admit_command(
            &state,
            &row.view(),
            Action::Command(command),
            command_id,
            None,
            self.0.now(),
            &POLICY,
        )
        .map_err(|_| PortError::Refused)?
        .with_sessions(session_rows(&rows));
        match self.0.engine.execute(admitted).await {
            Ok(_) => Ok(()),
            Err(crate::engine::EngineError::Exec(_)) => Err(PortError::Refused),
            Err(_) => Err(PortError::Unavailable),
        }
    }

    /// Served by `POST /auth/passkeys` (module documentation).
    async fn add_passkey(
        &self,
        a: AccountId,
        s: SessionId,
        reg: PasskeyRegistration,
        proof: StepUpProof,
    ) -> Result<(), PortError> {
        let _ = (a, s, reg, proof);
        Err(PortError::Unavailable)
    }
}

/// The recovery approval port.
pub(crate) struct CellRecovery<R: Runtime, V>(pub(super) Arc<Inner<R, V>>);

impl<R: Runtime, V: VaultClient> Recovery for CellRecovery<R, V> {
    async fn approve(
        &self,
        approver: AccountId,
        r: RecoveryId,
        proof: StepUpProof,
    ) -> Result<(), PortError> {
        let case = r.raw().to_be_bytes();
        let state = self.0.engine.state();
        let stepup_id = proof.step_up.0.to_be_bytes();
        let stepup = super::engine::stepup_view_of(&self.0, &state, stepup_id)
            .await?
            .ok_or(PortError::Refused)?;
        // The step-up names the session that proved it (I-78).
        let rows = self
            .0
            .backend
            .sessions_of(approver)
            .await
            .map_err(|_| PortError::Unavailable)?;
        let row = rows
            .iter()
            .find(|r| r.id == stepup.session && r.account == approver)
            .ok_or(PortError::Refused)?;
        let command = CellCommand::Auth(fstp_auth::AuthCommand::ApproveRecovery { case });
        let command_id = fstp_crypto::random_array::<16>().map_err(|_| PortError::Unavailable)?;
        let admitted = gate::admit_api_command(
            &state,
            &row.view(),
            Action::Command(command),
            command_id,
            proof.action.0,
            Some(&stepup),
            self.0.now(),
            &POLICY,
        )
        .map_err(|_| PortError::Refused)?;
        match self.0.engine.execute(admitted).await {
            Ok(_) => {
                // The holder receives a fresh enrolment token, as after the
                // route's approval (design section 8.5).
                crate::routes::send_enrolment_by(&*self.0.backend, case).await;
                Ok(())
            }
            Err(crate::engine::EngineError::Exec(_)) => Err(PortError::Refused),
            Err(_) => Err(PortError::Unavailable),
        }
    }
}

#[cfg(test)]
mod live_rows_tests {
    use super::*;
    use fstp_auth::Method;
    use std::cell::Cell;

    const MIN: i64 = 60_000_000;
    const T: i64 = 100 * MIN;

    fn row(id: u8, account: u128, last_used: i64) -> SessionRow {
        SessionRow {
            id: [id; 16],
            account: AccountId::from_raw(account),
            method: Method::Passkey,
            started: Timestamp::from_micros(T - 5 * MIN),
            last_used: Timestamp::from_micros(last_used),
            credential: None,
        }
    }

    /// Lists `rows` for account 7. The clock reads `T` until the read
    /// ends, then `after`, as when a concurrent request touches a
    /// session during the read.
    fn listed(rows: Vec<SessionRow>, after: i64) -> Result<Vec<[u8; 16]>, PortError> {
        let s = CellState::genesis();
        let clock = Cell::new(T);
        let read = async {
            clock.set(after);
            Ok(rows)
        };
        let live = fstp_rt::future::block_on(live_after(&s, AccountId::from_raw(7), read, || {
            Timestamp::from_micros(clock.get())
        }))?;
        Ok(live.iter().map(|r| r.id).collect())
    }

    /// P-72, R-LG-04: a session a concurrent request touched during the
    /// read is still listed, since the clock is read after the rows.
    #[test]
    fn p72_admin_list_keeps_a_session_touched_during_the_read() {
        assert_eq!(
            listed(vec![row(1, 7, T + 1_000_000)], T + 1_000_000),
            Ok(vec![[1; 16]])
        );
    }

    /// R-LG-04: only the account's own live sessions are listed, by id.
    #[test]
    fn rlg04_admin_list_keeps_the_accounts_live_sessions_by_id() {
        let rows = vec![row(3, 7, T), row(2, 8, T), row(1, 7, T - MIN)];
        assert_eq!(listed(rows, T), Ok(vec![[1; 16], [3; 16]]));
        assert_eq!(listed(Vec::new(), T), Ok(Vec::new()));
    }

    /// P-72: a session idle past its lifetime at the clock is not listed.
    #[test]
    fn p72_admin_list_drops_an_idle_session() {
        assert_eq!(listed(vec![row(1, 7, T - 31 * MIN)], T), Ok(Vec::new()));
    }

    /// R-LG-04: a failed read is unavailable, never an empty list.
    #[test]
    fn rlg04_admin_list_reports_a_failed_read() {
        let s = CellState::genesis();
        let r = fstp_rt::future::block_on(live_after(
            &s,
            AccountId::from_raw(7),
            async { Err(PortError::Unavailable) },
            || Timestamp::from_micros(T),
        ));
        assert_eq!(r.map(|v| v.len()), Err(PortError::Unavailable));
    }
}
