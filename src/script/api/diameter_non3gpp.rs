//! Typed SWx and S6b requests on serving or configured peer connections.
use super::diameter_originate::Destination;
use super::diameter_server::{build_child_spec, PyDiameterAnswer};
use crate::diameter::codec::{Avp, DiameterMsg};
use crate::diameter::{dictionary, non3gpp, originate, DiameterManager};
use pyo3::prelude::*;
use pyo3::types::PyList;

/// Validate the procedure before selecting a connection, then await its answer.
#[allow(clippy::too_many_arguments)]
pub(crate) fn request<'py>(
    python: Python<'py>,
    manager: &DiameterManager,
    command: u32,
    application: u32,
    user_name: &str,
    destination: Destination<'_>,
    session_id: Option<&str>,
    required: Avp,
    avps: Option<&Bound<'py, PyList>>,
    timeout_ms: u64,
) -> PyResult<Bound<'py, PyAny>> {
    if user_name.is_empty()
        || destination.realm.is_empty()
        || destination.host.is_some_and(str::is_empty)
        || session_id.is_some_and(str::is_empty)
    {
        return Err(pyo3::exceptions::PyValueError::new_err(
            "nonempty user, destination and session required",
        ));
    }
    let mut members = non3gpp::request_avps(application, user_name);
    members.push(required.clone());
    if let Some(avps) = avps {
        for item in avps.iter() {
            let item = build_child_spec(&item)?;
            if (item.vendor == 0 && non3gpp::FIXED_AVPS.contains(&item.code))
                || (item.code, item.vendor) == (required.code, required.vendor)
            {
                return Err(pyo3::exceptions::PyValueError::new_err(
                    "AVP is set by the request itself",
                ));
            }
            members.push(item);
        }
    }
    let connection = originate::connection(
        manager,
        destination.tenant,
        destination.peer,
        destination.host,
        destination.realm,
    )
    .or_else(|reason| {
        if destination.peer.is_none()
            && destination.host.is_none()
            && destination.tenant == originate::DEFAULT_TENANT
            && application == dictionary::S6B_APP_ID
        {
            if let Some(client) = manager.route_client(
                &crate::config::DiameterApplication::S6b,
                Some(destination.realm),
            ) {
                return Ok(std::sync::Arc::clone(client.peer()));
            }
        }
        Err(reason)
    })
    .map_err(|reason| match reason {
        originate::Unreachable::Host => super::diameter_originate::UnableToDeliver::new_err(
            "no connection to the destination host or relay for its realm",
        ),
        originate::Unreachable::NoConnection => {
            pyo3::exceptions::PyLookupError::new_err("no open Diameter connection")
        }
    })?;
    let wire = originate::wire(
        &connection,
        originate::Request {
            command_code: command,
            application_id: application,
            // SWx PPR's request ABNF omits PXY (clause 8.2.2.2).
            proxiable: !(application == dictionary::SWX_APP_ID && command == 305),
            session_id,
            destination_host: destination.host,
            destination_realm: destination.realm,
            avps: members,
        },
    )
    .map_err(|_| pyo3::exceptions::PyValueError::new_err("invalid request envelope"))?;
    crate::script::awaitable(python, async move {
        let answer = connection
            .send_request_timeout(wire, std::time::Duration::from_millis(timeout_ms))
            .await
            .map_err(|reason| match originate::failure(&reason) {
                originate::Failure::Timeout => pyo3::exceptions::PyTimeoutError::new_err(reason),
                originate::Failure::Connection => {
                    pyo3::exceptions::PyConnectionError::new_err(reason)
                }
            })?;
        let message = DiameterMsg::from_wire(&answer.raw)
            .map_err(|error| pyo3::exceptions::PyConnectionError::new_err(error.to_string()))?;
        Ok(PyDiameterAnswer::from_msg(message))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diameter::gba::test_support::bsf_peer_config;
    use crate::diameter::non3gpp::tests::{emit, vector};
    use crate::script::api::diameter::PyDiameter;
    use pyo3::types::PyDict;
    use std::sync::Arc;

    type Captured = Arc<std::sync::Mutex<Vec<Vec<u8>>>>;

    // Exercise the real reader/writer and correlation tasks without requiring
    // a listening socket. The remote side sends independently assembled bytes.
    fn answering_stream(answer: Vec<u8>) -> (Arc<crate::diameter::DiameterClient>, Captured) {
        use tokio::io::AsyncWriteExt;
        let (local, remote) = tokio::io::duplex(8192);
        let captured = Arc::new(std::sync::Mutex::new(Vec::new()));
        let capture = Arc::clone(&captured);
        tokio::spawn(async move {
            let (read, mut write) = tokio::io::split(remote);
            let mut reader = tokio::io::BufReader::new(read);
            while let Ok(request) = crate::diameter::codec::read_diameter_message(&mut reader).await
            {
                let mut answer = answer.clone();
                answer[12..20].copy_from_slice(&request[12..20]);
                capture.lock().unwrap().push(request);
                write.write_all(&answer).await.unwrap();
            }
        });
        let (tx, mut rx) = tokio::sync::mpsc::channel(16);
        tokio::spawn(async move { while rx.recv().await.is_some() {} });
        let peer = crate::diameter::peer::spawn_connection_tasks(bsf_peer_config(), local, tx);
        (
            Arc::new(crate::diameter::DiameterClient::new(peer)),
            captured,
        )
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn typed_requests_cross_the_connection_and_return_readable_answers() {
        pyo3::Python::initialize();
        for (method, answer_name, command, application, source) in [
            ("swx_rtr", "swx_rta", 304, 16777265, "d.swx_rtr('001010000000001', 'example.net', 'aaa.example.net', peer='peer', session_id='pgw;1;1')"),
            ("swx_ppr", "swx_ppa", 305, 16777265, "d.swx_ppr('001010000000001', [('Non-3GPP-IP-Access', 0), ('Non-3GPP-IP-Access-APN', 0), ('Context-Identifier', 1), ('APN-Configuration', [('Context-Identifier', 1), ('PDN-Type', 0), ('Service-Selection', 'internet')])], 'example.net', 'aaa.example.net', peer='peer', session_id='pgw;1;1')"),
            ("s6b_aar", "s6b_aaa", 265, 16777272, "d.s6b_aar('001010000000001', 'example.net', session_id='pgw;1;1', avps=[('Service-Selection', 'internet'), ('MIP6-Feature-Vector', 1 << 40)])"),
            ("s6b_str", "s6b_sta", 275, 16777272, "d.s6b_str('pgw;1;1', '001010000000001', 'example.net', peer='peer')"),
        ] {
            let (client, captured) = answering_stream(vector(answer_name));
            let manager = Arc::new(DiameterManager::new());
            manager.register("peer".to_string(), client);
            // Some test environments deny even socketpair writes, which
            // asyncio uses to wake the selector from a completion thread.
            // A timer keeps that selector progressing while the real request
            // and answer still cross the stream and correlation tasks.
            let source = format!("import asyncio\nasync def tick():\n    while True:\n        await asyncio.sleep(0.001)\nasync def run():\n    ticker = asyncio.create_task(tick())\n    try:\n        answer = await asyncio.wait_for({source}, timeout=3)\n        assert answer.result_code == 2001\n        assert answer.get_avp('Session-Id') == 'pgw;1;1'\n    finally:\n        ticker.cancel()\nasyncio.run(run())\n");
            tokio::task::spawn_blocking(move || Python::attach(|py| {
                let locals = PyDict::new(py);
                locals.set_item("d", Py::new(py, PyDiameter::new(manager)).unwrap()).unwrap();
                py.run(&std::ffi::CString::new(source).unwrap(), Some(&locals), None).unwrap();
            })).await.unwrap();
            let captured = captured.lock().unwrap();
            assert_eq!(captured.len(), 1);
            let msg = DiameterMsg::from_wire(&captured[0]).unwrap();
            assert_eq!((msg.application_id, msg.command_code), (application, command));
            assert_eq!(msg.get_str(dictionary::avp::SESSION_ID).as_deref(), Some("pgw;1;1"));
            assert_eq!(msg.avps.iter().filter(|a| a.code == 263).count(), 1);
            if application == 16777272 {
                assert!(msg.find(277, 0).is_none());
                assert_eq!(msg.find(258, 0).unwrap().as_u32(), Some(application));
            }
            if command == 305 { assert_eq!(msg.flags & 0x40, 0); }
            emit(&format!("script_{method}"), &captured[0]);
        }
    }

    #[test]
    fn invalid_arguments_are_checked_before_routing() {
        pyo3::Python::initialize();
        Python::attach(|py| {
            let locals = PyDict::new(py);
            locals
                .set_item(
                    "d",
                    Py::new(py, PyDiameter::new(Arc::new(DiameterManager::new()))).unwrap(),
                )
                .unwrap();
            py.run(c"for expression in [\n \"d.s6b_aar('', 'example.net')\",\n \"d.s6b_str('', 'imsi', 'example.net')\",\n \"d.swx_rtr('imsi', 'example.net', 'aaa.example.net', reason_code=4)\",\n \"d.s6b_aar('imsi', 'example.net', avps=[('Session-Id', 'duplicate')])\",\n \"d.s6b_aar('imsi', 'example.net', auth_request_type=0)\",\n \"d.s6b_str('s', 'imsi', 'example.net', termination_cause=9)\"]:\n    try:\n        eval(expression)\n    except ValueError:\n        pass\n    else:\n        raise AssertionError(expression)\n", Some(&locals), None).unwrap();
        });
    }

    #[test]
    fn handlers_read_swx_vectors_and_answer_with_aka_and_subscription_data() {
        let source = r#"
import _siphon_registry

def mar(req):
    assert req.application_name == 'SWx'
    assert req.get_avp('User-Name') == '001010000000001'
    answer = req.answer(2001)
    answer.set_avp('User-Name', req.get_avp('User-Name'))
    answer.set_avp('SIP-Number-Auth-Items', 1)
    answer.insert_avp('SIP-Auth-Data-Item', [
        ('SIP-Item-Number', 1), ('SIP-Authentication-Scheme', 'EAP-AKA'),
        ('SIP-Authenticate', bytes(range(32))),
        ('SIP-Authorization', bytes(range(32, 40))),
        ('Confidentiality-Key', bytes(range(48, 64))),
        ('Integrity-Key', bytes(range(64, 80)))])
    return answer

def sar(req):
    assert req.get_avp('Server-Assignment-Type') == 13
    answer = req.answer(2001)
    answer.set_avp('User-Name', req.get_avp('User-Name'))
    answer.set_avp('Non-3GPP-User-Data', [
        ('Non-3GPP-IP-Access', 0), ('Non-3GPP-IP-Access-APN', 0),
        ('Context-Identifier', 1), ('APN-Configuration', [
            ('Context-Identifier', 1), ('PDN-Type', 0),
            ('Service-Selection', 'internet'), ('MIP6-Agent-Info', [
                ('MIP-Home-Agent-Address', bytes.fromhex('0001c0000201'))])]),
        ('Trace-Info', [('Trace-Reference', b'\x00\xf1\x10\x00\x00\x01')]),
        ('UE-Usage-Type', 1)])
    return answer

def gateway(req):
    assert req.application_name == 'S6b'
    assert req.get_avp('Session-Id') == 'pgw;1;1'
    return req.answer(2001)

_siphon_registry.register('diameter.on_request', 'SWx:MAR', mar, False)
_siphon_registry.register('diameter.on_request', 'SWx:SAR', sar, False)
_siphon_registry.register('diameter.on_request', 'S6b:ASR', gateway, False)
_siphon_registry.register('diameter.on_request', 'S6b:RAR', gateway, False)
"#;
        for (input, output) in [
            ("swx_mar", "swx_maa"),
            ("swx_sar", "swx_saa"),
            ("s6b_asr", "s6b_asa"),
            ("s6b_rar", "s6b_raa"),
        ] {
            let wire = crate::script::diameter_dispatch::zn_serving_tests::answer_wire(
                source,
                &vector(input),
            );
            let msg = DiameterMsg::from_wire(&wire).unwrap();
            assert_eq!(msg.answer_result_codes().0, Some(2001), "{output}");
            assert_eq!((msg.hop_by_hop, msg.end_to_end), (0x11223344, 0x55667788));
            if output == "swx_maa" {
                let actual = crate::diameter::codec::decode_diameter(&wire).unwrap();
                let expected = crate::diameter::codec::decode_diameter(&vector(output)).unwrap();
                assert_eq!(
                    actual.avps["SIP-Auth-Data-Item"],
                    expected.avps["SIP-Auth-Data-Item"]
                );
            }
            if output == "swx_saa" {
                assert!(msg.find(1500, 10415).is_some());
            }
            if output.starts_with("s6b") {
                assert!(msg.find(258, 0).is_none());
            }
            emit(&format!("script_{output}"), &wire);
        }
    }

    #[test]
    fn swm_der_has_its_own_handler_and_eap_payload() {
        let source = "import _siphon_registry\ndef der(req):\n    assert req.application_name == 'SWm'\n    assert req.command_name == 'DER'\n    assert req.get_avp('EAP-Payload') == bytes.fromhex('0201000501')\n    answer = req.answer(2001)\n    answer.set_avp('EAP-Payload', bytes.fromhex('03010004'))\n    return answer\n_siphon_registry.register('diameter.on_request', 'SWm:DER', der, False)\n";
        let wire = crate::script::diameter_dispatch::zn_serving_tests::answer_wire(
            source,
            &vector("swm_der"),
        );
        let msg = DiameterMsg::from_wire(&wire).unwrap();
        assert_eq!(msg.answer_result_codes().0, Some(2001));
        assert_eq!(msg.find(258, 0).unwrap().as_u32(), Some(16777264));
        assert_eq!(msg.find(274, 0).unwrap().as_u32(), Some(3));
        emit("script_swm_dea", &wire);
        // SWm and S6b use the same command code, but different applications.
        let wire = crate::script::diameter_dispatch::zn_serving_tests::answer_wire(
            source,
            &vector("s6b_der"),
        );
        assert_eq!(
            DiameterMsg::from_wire(&wire)
                .unwrap()
                .answer_result_codes()
                .0,
            Some(3002)
        );
    }
}
