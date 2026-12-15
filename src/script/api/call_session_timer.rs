//! The argument of `call.session_timer()`: a timer of the call's own, or
//! `"off"` for none.

use pyo3::prelude::*;

use crate::b2bua::session_timer::{SessionTimerFields, SessionTimerOverride, SessionTimerSetting};

/// The setting `call.session_timer(expires, min_se, refresher)` names.
/// `expires` is the session interval in seconds, `"off"` for no timer, or
/// absent for the default interval. Anything else raises `ValueError`.
pub(crate) fn setting(
    expires: Option<&Bound<'_, PyAny>>,
    min_se: u32,
    refresher: &str,
) -> PyResult<SessionTimerSetting> {
    let invalid = |why: String| pyo3::exceptions::PyValueError::new_err(why);
    let expires = match expires {
        None => SessionTimerFields::DEFAULT_EXPIRES,
        Some(value) => {
            if let Ok(name) = value.extract::<String>() {
                if name == SessionTimerSetting::OFF {
                    return Ok(SessionTimerSetting::Off);
                }
                return Err(invalid(format!(
                    "session_timer expires must be seconds or \"off\", not {name:?}"
                )));
            }
            value.extract::<u32>().map_err(|_| {
                invalid("session_timer expires must be seconds or \"off\"".to_string())
            })?
        }
    };
    SessionTimerOverride::named(expires, min_se, refresher)
        .map(SessionTimerSetting::Run)
        .map_err(invalid)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::SessionRefresher;

    #[test]
    fn off_runs_no_timer() {
        Python::initialize();
        Python::attach(|python| {
            let off = pyo3::types::PyString::new(python, "off");
            assert_eq!(
                setting(Some(off.as_any()), 90, "b2bua").expect("off"),
                SessionTimerSetting::Off
            );
        });
    }

    #[test]
    fn seconds_or_nothing_run_a_timer() {
        Python::initialize();
        Python::attach(|python| {
            let seconds = 600_u32.into_pyobject(python).expect("an int");
            assert_eq!(
                setting(Some(seconds.as_any()), 90, "uac").expect("a timer"),
                SessionTimerSetting::Run(SessionTimerOverride {
                    session_expires: 600,
                    min_se: 90,
                    refresher: SessionRefresher::Uac,
                })
            );
            assert_eq!(
                setting(None, 90, "b2bua")
                    .expect("a timer")
                    .timer()
                    .map(|timer| timer.session_expires),
                Some(SessionTimerFields::DEFAULT_EXPIRES)
            );
        });
    }

    #[test]
    fn another_word_or_type_is_refused() {
        Python::initialize();
        Python::attach(|python| {
            let word = pyo3::types::PyString::new(python, "never");
            let error = setting(Some(word.as_any()), 90, "b2bua").expect_err("refused");
            assert!(error.to_string().contains("\"off\""), "{error}");
            let float = 1.5_f64.into_pyobject(python).expect("a float");
            assert!(setting(Some(float.as_any()), 90, "b2bua").is_err());
        });
    }
}
