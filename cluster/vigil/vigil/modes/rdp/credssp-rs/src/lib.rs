/*
 * Copyright Octelium Labs, LLC. All rights reserved.
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License version 3.
 */

use std::ffi::{c_char, CString};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::ptr;
use std::slice;

use sspi::credssp::{ClientMode, ClientState, CredSspClient, CredSspMode, TsRequest};
use sspi::ntlm::NtlmConfig;
use sspi::{AuthIdentity, Credentials, Username};

const WEBRDP_OK: i32 = 0;
const WEBRDP_ERR_INVALID_ARGUMENT: i32 = 1;
const WEBRDP_ERR_CREDSSP: i32 = 5;
#[allow(dead_code)]
const WEBRDP_ERR_KERBEROS_KDC_REQUIRED: i32 = 6;
#[allow(dead_code)]
const WEBRDP_ERR_AUTH_FAILED: i32 = 7;
const WEBRDP_ERR_INTERNAL: i32 = 255;

const CREDSSP_STATE_REPLY_NEEDED: i32 = 0;
const CREDSSP_STATE_FINAL: i32 = 1;

pub struct WebRDPCredssp {
    client: CredSspClient,
}

#[no_mangle]
pub unsafe extern "C" fn webrdp_credssp_new(
    server_pubkey: *const u8,
    server_pubkey_len: usize,
    domain: *const u8,
    domain_len: usize,
    username: *const u8,
    username_len: usize,
    password: *const u8,
    password_len: usize,
    target: *const u8,
    target_len: usize,
    out_client: *mut *mut WebRDPCredssp,
    out_error: *mut *mut c_char,
) -> i32 {
    if !out_error.is_null() {
        *out_error = ptr::null_mut();
    }

    if out_client.is_null() {
        set_error(out_error, "null out_client");
        return WEBRDP_ERR_INVALID_ARGUMENT;
    }

    *out_client = ptr::null_mut();

    let res = catch_unwind(AssertUnwindSafe(|| {
        new_impl(
            server_pubkey,
            server_pubkey_len,
            domain,
            domain_len,
            username,
            username_len,
            password,
            password_len,
            target,
            target_len,
        )
    }));

    match res {
        Ok(Ok(client)) => {
            *out_client = Box::into_raw(Box::new(client));
            WEBRDP_OK
        }
        Ok(Err((kind, msg))) => {
            set_error(out_error, &msg);
            kind
        }
        Err(_) => {
            set_error(out_error, "panic in webrdp_credssp_new");
            WEBRDP_ERR_INTERNAL
        }
    }
}

unsafe fn new_impl(
    server_pubkey: *const u8,
    server_pubkey_len: usize,
    domain: *const u8,
    domain_len: usize,
    username: *const u8,
    username_len: usize,
    password: *const u8,
    password_len: usize,
    target: *const u8,
    target_len: usize,
) -> Result<WebRDPCredssp, (i32, String)> {
    let pubkey = match bytes(server_pubkey, server_pubkey_len) {
        Some(b) if !b.is_empty() => b.to_vec(),
        _ => return Err((WEBRDP_ERR_INVALID_ARGUMENT, "missing server public key".into())),
    };

    let domain = utf8(domain, domain_len)
        .map_err(|_| (WEBRDP_ERR_INVALID_ARGUMENT, "invalid domain encoding".to_string()))?;
    let username = utf8(username, username_len)
        .map_err(|_| (WEBRDP_ERR_INVALID_ARGUMENT, "invalid username encoding".to_string()))?;
    if username.is_empty() {
        return Err((WEBRDP_ERR_INVALID_ARGUMENT, "missing username".into()));
    }
    let password = utf8(password, password_len)
        .map_err(|_| (WEBRDP_ERR_INVALID_ARGUMENT, "invalid password encoding".to_string()))?;
    let target = utf8(target, target_len)
        .map_err(|_| (WEBRDP_ERR_INVALID_ARGUMENT, "invalid target encoding".to_string()))?;

    let uname = Username::new(&username, if domain.is_empty() { None } else { Some(&domain) })
        .map_err(|e| (WEBRDP_ERR_INVALID_ARGUMENT, format!("invalid username: {e}")))?;

    let identity = AuthIdentity {
        username: uname,
        password: password.into(),
    };

    let client = CredSspClient::new(
        pubkey,
        Credentials::AuthIdentity(identity),
        CredSspMode::WithCredentials,
        ClientMode::Ntlm(NtlmConfig::default()),
        target,
    )
    .map_err(|e| (WEBRDP_ERR_CREDSSP, format!("credssp init: {e}")))?;

    Ok(WebRDPCredssp { client })
}

#[no_mangle]
pub unsafe extern "C" fn webrdp_credssp_step(
    client: *mut WebRDPCredssp,
    incoming: *const u8,
    incoming_len: usize,
    out_outgoing: *mut *mut u8,
    out_outgoing_len: *mut usize,
    out_state: *mut i32,
    out_error: *mut *mut c_char,
) -> i32 {
    if !out_error.is_null() {
        *out_error = ptr::null_mut();
    }

    if out_outgoing.is_null() || out_outgoing_len.is_null() || out_state.is_null() {
        set_error(out_error, "null output pointer");
        return WEBRDP_ERR_INVALID_ARGUMENT;
    }

    *out_outgoing = ptr::null_mut();
    *out_outgoing_len = 0;
    *out_state = CREDSSP_STATE_REPLY_NEEDED;

    let res = catch_unwind(AssertUnwindSafe(|| step_impl(client, incoming, incoming_len)));

    match res {
        Ok(Ok((buf, state))) => {
            let (p, l) = leak_bytes(buf);
            *out_outgoing = p;
            *out_outgoing_len = l;
            *out_state = state;
            WEBRDP_OK
        }
        Ok(Err((kind, msg))) => {
            set_error(out_error, &msg);
            kind
        }
        Err(_) => {
            set_error(out_error, "panic in webrdp_credssp_step");
            WEBRDP_ERR_INTERNAL
        }
    }
}

unsafe fn step_impl(
    client: *mut WebRDPCredssp,
    incoming: *const u8,
    incoming_len: usize,
) -> Result<(Vec<u8>, i32), (i32, String)> {
    if client.is_null() {
        return Err((WEBRDP_ERR_INVALID_ARGUMENT, "null client".into()));
    }
    let client = &mut *client;

    let ts_request = if incoming_len == 0 {
        TsRequest::default()
    } else {
        let b = bytes(incoming, incoming_len)
            .ok_or((WEBRDP_ERR_INVALID_ARGUMENT, "null incoming buffer".to_string()))?;
        TsRequest::from_buffer(b)
            .map_err(|e| (WEBRDP_ERR_CREDSSP, format!("decode TSRequest: {e}")))?
    };

    let state = client
        .client
        .process(ts_request)
        .resolve_to_result()
        .map_err(|e| (WEBRDP_ERR_CREDSSP, format!("credssp: {e}")))?;

    let (req, st) = match state {
        ClientState::ReplyNeeded(req) => (req, CREDSSP_STATE_REPLY_NEEDED),
        ClientState::FinalMessage(req) => (req, CREDSSP_STATE_FINAL),
    };

    let len = req.buffer_len()
        .map_err(|e| (WEBRDP_ERR_CREDSSP, format!("encode TSRequest: {e}")))?;
    let mut buf = Vec::with_capacity(len as usize);
    req.encode_ts_request(&mut buf)
        .map_err(|e| (WEBRDP_ERR_CREDSSP, format!("encode TSRequest: {e}")))?;

    Ok((buf, st))
}

#[no_mangle]
pub unsafe extern "C" fn webrdp_credssp_free(client: *mut WebRDPCredssp) {
    if client.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        drop(Box::from_raw(client));
    }));
}

#[no_mangle]
pub unsafe extern "C" fn webrdp_free_bytes(ptr: *mut u8, len: usize) {
    if ptr.is_null() || len == 0 {
        return;
    }
    drop(Vec::from_raw_parts(ptr, len, len));
}

#[no_mangle]
pub unsafe extern "C" fn webrdp_free_string(ptr: *mut c_char) {
    if ptr.is_null() {
        return;
    }
    drop(CString::from_raw(ptr));
}

unsafe fn bytes<'a>(p: *const u8, len: usize) -> Option<&'a [u8]> {
    if len == 0 {
        return Some(&[]);
    }
    if p.is_null() {
        return None;
    }
    Some(slice::from_raw_parts(p, len))
}

unsafe fn utf8(p: *const u8, len: usize) -> Result<String, ()> {
    let b = bytes(p, len).ok_or(())?;
    std::str::from_utf8(b).map(|s| s.to_owned()).map_err(|_| ())
}

unsafe fn set_error(out_error: *mut *mut c_char, msg: &str) {
    if out_error.is_null() {
        return;
    }
    *out_error = CString::new(msg).map(|c| c.into_raw()).unwrap_or(ptr::null_mut());
}

fn leak_bytes(v: Vec<u8>) -> (*mut u8, usize) {
    if v.is_empty() {
        return (ptr::null_mut(), 0);
    }
    let boxed = v.into_boxed_slice();
    let len = boxed.len();
    let p = Box::into_raw(boxed) as *mut u8;
    (p, len)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;
    use sspi::credssp::{CredSspServer, CredentialsProxy, ServerMode, ServerState};

    struct TestCredentials(AuthIdentity);

    impl CredentialsProxy for TestCredentials {
        type AuthenticationData = AuthIdentity;

        fn auth_data_by_user(&mut self, username: &Username) -> io::Result<AuthIdentity> {
            assert_eq!(username, &self.0.username);
            Ok(self.0.clone())
        }

        fn auth_data(&mut self) -> io::Result<Vec<AuthIdentity>> {
            Ok(vec![self.0.clone()])
        }
    }

    #[test]
    fn ntlm_credssp_handshake() {
        let public_key = b"server public key";
        let domain = b"DOMAIN";
        let username = b"testuser";
        let password = b"testpassword";
        let target = b"TERMSRV/server";
        let mut client = unsafe {
            new_impl(
                public_key.as_ptr(), public_key.len(),
                domain.as_ptr(), domain.len(),
                username.as_ptr(), username.len(),
                password.as_ptr(), password.len(),
                target.as_ptr(), target.len(),
            ).unwrap()
        };
        let identity = AuthIdentity {
            username: Username::new("testuser", Some("DOMAIN")).unwrap(),
            password: String::from("testpassword").into(),
        };
        let mut server = CredSspServer::new(
            public_key.to_vec(),
            TestCredentials(identity.clone()),
            ServerMode::Ntlm(NtlmConfig::default()),
        ).unwrap();
        let mut incoming = Vec::new();

        for _ in 0..8 {
            let (outgoing, state) = unsafe {
                step_impl(&mut client, incoming.as_ptr(), incoming.len()).unwrap()
            };
            let request = TsRequest::from_buffer(&outgoing).unwrap();
            match server.process(request).resolve_to_result().unwrap() {
                ServerState::ReplyNeeded(reply) => {
                    assert_eq!(state, CREDSSP_STATE_REPLY_NEEDED);
                    incoming.clear();
                    reply.encode_ts_request(&mut incoming).unwrap();
                }
                ServerState::Finished(received) => {
                    assert_eq!(state, CREDSSP_STATE_FINAL);
                    assert_eq!(received.username, identity.username);
                    return;
                }
            }
        }

        panic!("CredSSP did not complete within eight round trips");
    }
}
