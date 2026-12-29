// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! A home gateway on loopback that speaks UPnP, written from the specifications.

use std::fmt::Write as _;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use i2p::upnp::element;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, UdpSocket};

/// A description as a small gateway serves it.
pub const DESCRIPTION: &str = r#"<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
 <device><deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>
  <deviceList><device><deviceList><device>
   <serviceList>
    <service><serviceType>urn:schemas-upnp-org:service:WANCommonInterfaceConfig:1</serviceType>
     <controlURL>/ctl/CmnIfCfg</controlURL></service>
    <service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>
     <controlURL>/ctl/IPConn</controlURL></service>
   </serviceList>
  </device></deviceList></device></deviceList>
 </device>
</root>"#;

/// How the gateway ends each HTTP answer.
#[derive(Clone, Copy, Default)]
pub enum Reply {
    /// Close after the answer.
    #[default]
    Close,
    /// Send a length and wait for the client to close.
    Length,
    /// Send chunks and wait for the client to close.
    Chunked,
}

/// What the fake gateway was asked.
#[derive(Default)]
pub struct Asked {
    /// Framing for the description and all SOAP calls.
    pub reply: Reply,
    /// Each call: the action and the lease asked for.
    pub calls: Mutex<Vec<String>>,
    /// How many more calls fail, as while a gateway restarts.
    pub failing: AtomicUsize,
}

/// A gateway on loopback: answers searches at the returned address, and SOAP calls. It forwards
/// ports only without end, and its public address is `external`.
pub async fn gateway(external: &'static str, asked: Arc<Asked>) -> SocketAddr {
    serve(external, asked, false).await
}

/// A gateway that forwards no port at all: every mapping fails with 718, "conflict".
pub async fn refusing_gateway(external: &'static str, asked: Arc<Asked>) -> SocketAddr {
    serve(external, asked, true).await
}

async fn serve(external: &'static str, asked: Arc<Asked>, refusing: bool) -> SocketAddr {
    let web = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let web_at = web.local_addr().unwrap();
    let ssdp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let ssdp_at = ssdp.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buffer = [0; 1500];
        loop {
            // Windows reports here that whoever asked is gone, which must not end the gateway.
            let Ok((_, from)) = ssdp.recv_from(&mut buffer).await else { continue };
            // A stranger's answer first, which must be ignored, then the gateway's.
            let wrong = "HTTP/1.1 200 OK\r\nLOCATION: http://10.9.9.9:1/x.xml\r\n\r\n".to_owned();
            let right = format!("HTTP/1.1 200 OK\r\nLOCATION: http://{web_at}/rootDesc.xml\r\n\r\n");
            ssdp.send_to(wrong.as_bytes(), from).await.unwrap();
            ssdp.send_to(right.as_bytes(), from).await.unwrap();
        }
    });
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = web.accept().await {
            let asked = asked.clone();
            tokio::spawn(async move {
                let mut request = Vec::new();
                let mut buffer = [0; 4096];
                // Requests here are small: read until the envelope or the GET ends.
                loop {
                    let read = socket.read(&mut buffer).await.unwrap();
                    request.extend_from_slice(&buffer[..read]);
                    let text = String::from_utf8_lossy(&request);
                    if read == 0
                        || text.ends_with("</s:Envelope>\r\n")
                        || text.starts_with("GET") && text.ends_with("\r\n\r\n")
                    {
                        break;
                    }
                }
                let text = String::from_utf8_lossy(&request).into_owned();
                let (status, body) = if text.starts_with("GET") {
                    (200, DESCRIPTION.to_owned())
                } else if asked
                    .failing
                    .try_update(Ordering::Relaxed, Ordering::Relaxed, |left| left.checked_sub(1))
                    .is_ok()
                {
                    (500, "<UPnPError><errorCode>501</errorCode></UPnPError>".to_owned())
                } else if text.contains("#GetExternalIPAddress") {
                    (200, format!("<NewExternalIPAddress>{external}</NewExternalIPAddress>"))
                } else if refusing && text.contains("#AddPortMapping") {
                    (500, "<UPnPError><errorCode>718</errorCode></UPnPError>".to_owned())
                } else if text.contains("<NewLeaseDuration>3600<") {
                    (500, "<UPnPError><errorCode>725</errorCode></UPnPError>".to_owned())
                } else {
                    (200, String::new())
                };
                let action = text.split("SOAPAction: \"").nth(1).and_then(|rest| rest.split('#').nth(1));
                let action = action.and_then(|rest| rest.split('"').next()).unwrap_or("GET").to_owned();
                let lease =
                    element(&text, "NewLeaseDuration").map_or_else(String::new, |lease| format!(" {lease}"));
                let protocol =
                    element(&text, "NewProtocol").map_or_else(String::new, |name| format!(" {name}"));
                asked.calls.lock().unwrap().push(format!("{action}{protocol}{lease}"));
                let answer = match asked.reply {
                    Reply::Close => format!("HTTP/1.1 {status} X\r\n\r\n{body}"),
                    Reply::Length => {
                        format!("HTTP/1.1 {status} X\r\nContent-Length: {}\r\n\r\n{body}", body.len())
                    }
                    Reply::Chunked => {
                        let mut answer = format!("HTTP/1.1 {status} X\r\nTransfer-Encoding: chunked\r\n\r\n");
                        if !body.is_empty() {
                            write!(answer, "{:x}\r\n{body}\r\n", body.len()).unwrap();
                        }
                        answer.push_str("0\r\n\r\n");
                        answer
                    }
                };
                socket.write_all(answer.as_bytes()).await.unwrap();
                if !matches!(asked.reply, Reply::Close) {
                    let _ = socket.read(&mut buffer).await;
                }
            });
        }
    });
    ssdp_at
}
