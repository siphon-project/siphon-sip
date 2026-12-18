//! The `gateway_group=` argument of the methods that dial a leg:
//! `call.dial()`, `call.accept_refer()`, `b2bua.originate()` and
//! `b2bua.replace_peer()`.
//!
//! A leg sent through a group goes to a member of it, selected when the leg is
//! sent, while the dialled URI stays its Request-URI; it answers its
//! challenges as that group's account alone. Naming the group is how a script
//! that knows which trunk a call is for says so, where the URI's host may be
//! shared by several trunks with different accounts.

use pyo3::prelude::*;

use crate::gateway::group_member::{self, GroupMemberRefusal};
use crate::gateway::DispatcherManager;

/// Refuse a `gateway_group=` that cannot go on the leg as named: an empty
/// name, or one beside a `next_hop=` (two answers to where the leg goes).
/// Whether the group exists is left to [`check_available`] or the dispatcher.
pub(crate) fn check_shape(
    method: &str,
    gateway_group: Option<&str>,
    next_hop: Option<&str>,
) -> PyResult<()> {
    let Some(group) = gateway_group else {
        return Ok(());
    };
    if group.trim().is_empty() {
        return Err(pyo3::exceptions::PyValueError::new_err(format!(
            "{method}(gateway_group=…) must name a configured gateway group"
        )));
    }
    if next_hop.is_some() {
        return Err(pyo3::exceptions::PyValueError::new_err(format!(
            "{method}(): gateway_group and next_hop both say where the leg goes: name one"
        )));
    }
    Ok(())
}

/// [`check_shape`], then refuse a group that could take no leg now, for a
/// method whose leg is sent once the handler returns: a group that is not
/// configured is a `ValueError` (the script named something that does not
/// exist), one whose members are all down a `RuntimeError` (it may come back).
/// Each names the group.
pub(crate) fn check_available(
    method: &str,
    gateway_group: Option<&str>,
    next_hop: Option<&str>,
    manager: Option<&DispatcherManager>,
) -> PyResult<()> {
    check_shape(method, gateway_group, next_hop)?;
    let Some(group) = gateway_group else {
        return Ok(());
    };
    match group_member::check_member_available(manager, group) {
        Ok(()) => Ok(()),
        Err(refusal @ GroupMemberRefusal::Unknown(_)) => Err(
            pyo3::exceptions::PyValueError::new_err(format!("{method}(): {refusal}")),
        ),
        Err(refusal @ GroupMemberRefusal::Unavailable(_)) => Err(
            pyo3::exceptions::PyRuntimeError::new_err(format!("{method}(): {refusal}")),
        ),
    }
}

/// The manager the running process routes through, for [`check_available`].
pub(crate) fn running_manager() -> Option<&'static DispatcherManager> {
    super::gateway_manager().map(|manager| manager.as_ref())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gateway::{Algorithm, Destination, DispatcherGroup};
    use crate::transport::Transport;

    fn manager() -> DispatcherManager {
        let manager = DispatcherManager::new();
        manager.add_group(DispatcherGroup::new(
            "trunk-b".to_string(),
            Algorithm::RoundRobin,
            vec![Destination::new(
                "sip:198.51.100.10:5060".to_string(),
                "198.51.100.10:5060".parse().expect("address"),
                Transport::Udp,
                1,
                1,
            )],
        ));
        manager
    }

    fn message(error: PyErr) -> (bool, String) {
        pyo3::Python::initialize();
        Python::attach(|python| {
            (
                error.is_instance_of::<pyo3::exceptions::PyValueError>(python),
                error.value(python).to_string(),
            )
        })
    }

    #[test]
    fn no_group_and_a_known_group_with_a_member_up_pass() {
        let manager = manager();
        assert!(check_available("call.dial", None, None, Some(&manager)).is_ok());
        assert!(check_available("call.dial", Some("trunk-b"), None, Some(&manager)).is_ok());
    }

    #[test]
    fn an_unknown_group_is_a_value_error_naming_it() {
        let manager = manager();
        let (value_error, text) = message(
            check_available("call.dial", Some("trunk-z"), None, Some(&manager))
                .expect_err("unknown"),
        );
        assert!(value_error);
        assert!(text.contains("no gateway group named 'trunk-z'"), "{text}");
        let (value_error, _) =
            message(check_available("call.dial", Some("trunk-z"), None, None).expect_err("none"));
        assert!(value_error, "with no gateway configured no group is known");
    }

    #[test]
    fn a_group_with_every_member_down_is_a_runtime_error_naming_it() {
        let manager = manager();
        manager
            .get_group("trunk-b")
            .expect("group")
            .mark_down("sip:198.51.100.10:5060");
        let error = check_available("call.dial", Some("trunk-b"), None, Some(&manager))
            .expect_err("all down");
        pyo3::Python::initialize();
        Python::attach(|python| {
            assert!(error.is_instance_of::<pyo3::exceptions::PyRuntimeError>(python));
            assert!(error
                .value(python)
                .to_string()
                .contains("gateway group 'trunk-b' has no member available"));
        });
    }

    #[test]
    fn a_group_beside_a_next_hop_or_an_empty_one_is_refused() {
        let manager = manager();
        let (value_error, text) = message(
            check_available(
                "call.dial",
                Some("trunk-b"),
                Some("sip:198.51.100.10"),
                Some(&manager),
            )
            .expect_err("both"),
        );
        assert!(value_error);
        assert!(text.contains("name one"), "{text}");
        let (value_error, _) =
            message(check_shape("b2bua.originate", Some(" "), None).expect_err("empty"));
        assert!(value_error);
    }
}
