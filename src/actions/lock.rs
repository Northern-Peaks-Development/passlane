use crate::actions::Action;
use crate::completion_cache;
use crate::keychain;
use crate::session_agent::RevokeOutcome;
use crate::vault_registry;
use passlane_core::vault::entities::Error;

pub struct LockAction {
    /// Lock every registered vault instead of just the current one.
    pub all: bool,
}

impl LockAction {
    pub fn new(all: bool) -> LockAction {
        LockAction { all }
    }
}

/// A vault is locked when its master password is gone from the keychain
/// **and** the session agent no longer holds a session for it. "No
/// entry" is the normal already-locked case; any other error means the
/// stored password may still be there and must not be reported as locked.
/// Cache removal is best-effort: a leftover cache only leaks service names.
fn lock_vault(name: &str) -> String {
    let mut message = match keychain::delete_master_password_if_stored(name) {
        Ok(true) => {
            completion_cache::clear_cache_for(name);
            format!("Vault '{}' locked", name)
        }
        Ok(false) => format!("Vault '{}' was already locked", name),
        Err(e) => format!(
            "Warning: could not lock vault '{}': {} — its stored master password may still be in the keychain",
            name, e
        ),
    };
    // Locking must not leave the vault effectively unlocked through a
    // live agent session. A missing agent is a no-op; an agent that is
    // running but fails to revoke is called out — the vault would stay
    // unlockable through it, which must never be reported as plain
    // success.
    match crate::session_agent::revoke_vault_sessions(name) {
        crate::session_agent::RevokeOutcome::Revoked(count) if count > 0 => {
            message.push_str(&format!("; revoked {count} agent session(s)"));
        }
        crate::session_agent::RevokeOutcome::Revoked(_) => {}
        crate::session_agent::RevokeOutcome::AgentAbsent => {}
        crate::session_agent::RevokeOutcome::Failed => {
            message.push_str("; WARNING: agent sessions may still be live");
        }
    }
    message
}

/// What `lock --all` says about the sessions the agent held for vaults
/// that are not registered (any more), after everything was revoked.
fn unregistered_sessions_line(outcome: RevokeOutcome) -> Option<String> {
    match outcome {
        RevokeOutcome::Revoked(strays) if strays > 0 => Some(format!(
            "Revoked {strays} agent session(s) of unregistered vaults"
        )),
        RevokeOutcome::Failed => {
            Some("WARNING: agent sessions may still be live (see the warning above)".to_string())
        }
        RevokeOutcome::Revoked(_) | RevokeOutcome::AgentAbsent => None,
    }
}

/// The result of `lock --all`: one line per registered vault (or that
/// there is none), then what the agent held beyond those.
fn lock_all_summary(mut lines: Vec<String>, agent: RevokeOutcome) -> String {
    if lines.is_empty() {
        lines.push("No vaults configured".to_string());
    }
    lines.extend(unregistered_sessions_line(agent));
    lines.join("\n")
}

impl Action for LockAction {
    fn run(&self) -> Result<String, Error> {
        if self.all {
            let vaults = vault_registry::load()?;
            let lines: Vec<String> = vaults.iter().map(|v| lock_vault(&v.name)).collect();
            // The agent is asked whatever the registry holds: a session
            // can outlive the registration of its vault, and "everything"
            // includes it.
            Ok(lock_all_summary(
                lines,
                crate::session_agent::revoke_all_sessions(),
            ))
        } else {
            let config = vault_registry::current()?;
            Ok(lock_vault(&config.name))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lock_all_reports_each_vault_and_then_the_agents_other_sessions() {
        let vaults = || {
            vec![
                "Vault 'a' locked".to_string(),
                "Vault 'b' locked".to_string(),
            ]
        };
        assert_eq!(
            lock_all_summary(vaults(), RevokeOutcome::AgentAbsent),
            "Vault 'a' locked\nVault 'b' locked"
        );
        assert_eq!(
            lock_all_summary(vaults(), RevokeOutcome::Revoked(0)),
            "Vault 'a' locked\nVault 'b' locked"
        );
        assert_eq!(
            lock_all_summary(vaults(), RevokeOutcome::Revoked(2)),
            "Vault 'a' locked\nVault 'b' locked\n\
             Revoked 2 agent session(s) of unregistered vaults"
        );
        assert!(
            lock_all_summary(vaults(), RevokeOutcome::Failed)
                .ends_with("WARNING: agent sessions may still be live (see the warning above)")
        );
    }

    #[test]
    fn lock_all_with_no_vault_registered_still_reports_the_agent() {
        assert_eq!(
            lock_all_summary(Vec::new(), RevokeOutcome::AgentAbsent),
            "No vaults configured"
        );
        assert_eq!(
            lock_all_summary(Vec::new(), RevokeOutcome::Revoked(1)),
            "No vaults configured\nRevoked 1 agent session(s) of unregistered vaults"
        );
        assert_eq!(
            lock_all_summary(Vec::new(), RevokeOutcome::Failed),
            "No vaults configured\n\
             WARNING: agent sessions may still be live (see the warning above)"
        );
    }
}
