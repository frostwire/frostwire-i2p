// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! UPnP: what gateways answer, and a gateway on loopback that forwards ports.
#![allow(clippy::unwrap_used)]

mod common;

use std::net::Ipv4Addr;
use std::sync::Arc;

use common::igd::{Asked, DESCRIPTION, Reply, gateway};

use i2p::upnp::{
    HttpProgress, Protocol, Url, add_mapping, control_url, delete_mapping, element, external_address, fault,
    find_gateway, http_body, http_progress, location, only_permanent, parse_url,
};
use tokio::net::UdpSocket;

fn base() -> Url {
    Url { host: Ipv4Addr::new(192, 168, 1, 1), port: 5000, path: "/rootDesc.xml".into() }
}

#[test]
fn test_answers_to_a_search_name_the_description() {
    let answer = b"HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=120\r\nLocation: http://192.168.1.1:5000/rootDesc.xml\r\n\r\n";
    assert_eq!(location(answer), Some("http://192.168.1.1:5000/rootDesc.xml"));
    assert_eq!(location(b"HTTP/1.1 404 Not Found\r\nLOCATION: http://x/\r\n\r\n"), None);
    assert_eq!(location(b"NOTIFY * HTTP/1.1\r\n\r\n"), None);
    assert_eq!(location(&[0xff, 0xfe]), None);
}

#[test]
fn test_urls_are_ipv4_literals_on_the_gateway() {
    assert_eq!(parse_url("http://192.168.1.1:5000/rootDesc.xml", None), Some(base()));
    let plain = parse_url("http://10.0.0.1", None).unwrap();
    assert_eq!((plain.port, plain.path.as_str()), (80, "/"));
    assert_eq!(parse_url("/ctl/IPConn", Some(&base())).unwrap().path, "/ctl/IPConn");
    for bad in ["/relative-without-base", "https://192.168.1.1/", "http://router.local/", "http://1.2.3.4:x/"]
    {
        assert_eq!(parse_url(bad, None), None, "{bad}");
    }
}

#[test]
fn test_the_description_names_the_service_that_forwards_ports() {
    let (service, url) = control_url(DESCRIPTION, &base()).unwrap();
    assert_eq!(service, "urn:schemas-upnp-org:service:WANIPConnection:1");
    assert_eq!(url, Url { path: "/ctl/IPConn".into(), ..base() });
    // A newer version wins; PPP serves too.
    let both = DESCRIPTION.replace("WANCommonInterfaceConfig:1", "WANIPConnection:2");
    assert_eq!(control_url(&both, &base()).unwrap().0, "urn:schemas-upnp-org:service:WANIPConnection:2");
    let ppp = DESCRIPTION.replace("WANIPConnection:1", "WANPPPConnection:1");
    assert!(control_url(&ppp, &base()).is_some());
    // A URLBase changes where relative URLs lead, but never to another host.
    let based = DESCRIPTION.replace("<device>", "<URLBase>http://192.168.1.1:49000/</URLBase><device>");
    assert_eq!(control_url(&based, &base()).unwrap().1.port, 49000);
    let elsewhere = DESCRIPTION.replace("/ctl/IPConn", "http://8.8.8.8/ctl/IPConn");
    assert!(control_url(&elsewhere, &base()).is_none());
    let based_elsewhere =
        DESCRIPTION.replace("<device>", "<URLBase>http://127.0.0.1:8080/</URLBase><device>");
    assert!(control_url(&based_elsewhere, &base()).is_none(), "a URLBase cannot move the calls");
    let public = Url { host: Ipv4Addr::new(8, 8, 8, 8), ..base() };
    assert!(control_url(DESCRIPTION, &public).is_none(), "gateways are on our network");
    assert!(control_url("<root></root>", &base()).is_none());
}

#[test]
fn test_http_answers_plain_and_chunked() {
    assert_eq!(http_body(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"), Some((200, b"ok".to_vec())));
    let chunked =
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nWiki\r\n6;x=y\r\npedia \r\n0\r\n\r\n";
    assert_eq!(http_body(chunked), Some((200, b"Wikipedia ".to_vec())));
    assert_eq!(http_body(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n"), None);
    assert_eq!(http_body(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n9\r\nshort"), None);
    assert_eq!(http_body(b"no head at all"), None);
}

#[test]
fn test_when_an_http_answer_is_complete() {
    for (response, complete, body) in [
        ("Content-Length: 2\r\n\r", false, None),
        ("Content-Length: 2\r\n\r\no", false, Some("o")),
        ("Content-Length: 2\r\n\r\nok", true, Some("ok")),
        ("content-length: 2\r\n\r\nokmore", true, Some("ok")),
        ("Content-Length: +2\r\n\r\nokmore", false, Some("okmore")),
        ("Content-Length: bad\r\n\r\nok", false, Some("ok")),
        ("Connection: close\r\n\r\nok", false, Some("ok")),
        ("Content-Length: 0\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n", false, None),
        ("Transfer-Encoding: chunked\r\nContent-Length: 1\r\n\r\n2\r\nok\r\n0\r\n", true, Some("ok")),
    ] {
        let answer = format!("HTTP/1.1 200 OK\r\n{response}");
        let bytes = answer.as_bytes();
        let mut progress = HttpProgress::Headers;
        for end in 1..=bytes.len() {
            progress = http_progress(&bytes[..end], progress);
        }
        assert_eq!(progress == HttpProgress::Complete, complete, "{response:?}");
        assert_eq!(http_progress(bytes, HttpProgress::Headers), progress);
        assert_eq!(http_body(bytes), body.map(|text| (200, text.as_bytes().to_vec())));
    }
}

#[test]
fn test_soap_values_and_faults() {
    let answer =
        "<s:Body><u:GetExternalIPAddressResponse><NewExternalIPAddress> 11.22.33.44 </NewExternalIPAddress>";
    assert_eq!(element(answer, "NewExternalIPAddress"), Some("11.22.33.44"));
    assert_eq!(element(answer, "Missing"), None);
    assert_eq!(fault("<UPnPError><errorCode>725</errorCode></UPnPError>"), Some(725));
    assert_eq!(fault("<errorCode>many</errorCode>"), None);
    assert!(only_permanent(&i2p::Error::Network("UPnP AddPortMapping failed: 725".into())));
    assert!(!only_permanent(&i2p::Error::Network("UPnP AddPortMapping failed: 718".into())));
}

#[test]
fn test_gateway_keeps_open_after_content_length() {
    check_gateway(Reply::Length);
}

#[test]
fn test_gateway_keeps_open_after_last_chunk() {
    check_gateway(Reply::Chunked);
}

#[test]
fn test_a_gateway_is_found_asked_and_told_to_forward_a_port() {
    check_gateway(Reply::Close);
}

fn check_gateway(reply: Reply) {
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let asked = Arc::new(Asked { reply, ..Asked::default() });
    runtime.block_on(async {
        let ssdp = gateway("11.22.33.44", asked.clone()).await;
        let found =
            find_gateway(ssdp).await.expect("gateway sent its description but discovery returned None");
        assert_eq!(found.service, "urn:schemas-upnp-org:service:WANIPConnection:1");
        assert_eq!((found.control.path.as_str(), found.local), ("/ctl/IPConn", Ipv4Addr::LOCALHOST));
        assert_eq!(external_address(&found).await.unwrap(), Ipv4Addr::new(11, 22, 33, 44));
        let refused = add_mapping(&found, Protocol::Tcp, 9111, 3600).await.unwrap_err();
        assert!(only_permanent(&refused), "{refused}");
        add_mapping(&found, Protocol::Udp, 9111, 0).await.unwrap();
        delete_mapping(&found, Protocol::Udp, 9111).await.unwrap();
    });
    let calls = asked.calls.lock().unwrap().clone();
    let expected = [
        "GET",
        "GetExternalIPAddress",
        "AddPortMapping TCP 3600",
        "AddPortMapping UDP 0",
        "DeletePortMapping UDP",
    ];
    assert_eq!(calls, expected);
}

#[test]
fn test_failed_renewal_does_not_forget_a_permanent_mapping() {
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let asked = Arc::new(Asked::default());
    runtime.block_on(async {
        let found = find_gateway(gateway("11.22.33.44", asked.clone()).await).await.unwrap();
        let mappings = i2p::upnp::Mappings::default();
        mappings.forward(&found, Protocol::Udp, 9111, 0).await.unwrap();
        assert!(mappings.forward(&found, Protocol::Udp, 9111, 3600).await.is_err());
        assert!(mappings.forward(&found, Protocol::Tcp, 9111, 3600).await.is_err());
        mappings.remove(Protocol::Tcp).await;
        mappings.remove(Protocol::Udp).await;
        mappings.remove(Protocol::Udp).await;
    });
    let calls = asked.calls.lock().unwrap();
    let deletes: Vec<_> = calls.iter().filter(|call| call.starts_with("Delete")).collect();
    assert_eq!(deletes.len(), 1);
    assert_eq!(deletes[0], "DeletePortMapping UDP");
}

#[test]
fn test_nobody_answering_a_search_means_no_gateway() {
    let runtime = tokio::runtime::Runtime::new().unwrap();
    runtime.block_on(async {
        // A socket that never answers.
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        assert!(find_gateway(silent.local_addr().unwrap()).await.is_none());
    });
}

#[test]
fn test_a_relative_url_starts_where_the_description_is() {
    let path = |text: &str, base: &str| {
        let base = Url { path: base.to_owned(), ..self::base() };
        parse_url(text, Some(&base)).map(|url| url.path)
    };
    assert_eq!(path("ctl/IPConn", "/rootDesc.xml").as_deref(), Some("/ctl/IPConn"));
    assert_eq!(path("ctl/IPConn", "/upnp/desc.xml?a=/b").as_deref(), Some("/upnp/ctl/IPConn"));
    assert_eq!(path("ctl?to=http://x/", "/").as_deref(), Some("/ctl?to=http://x/"));
    assert_eq!(path("https://192.168.1.1/ctl", "/"), None, "another scheme is not a relative URL");
    assert_eq!(path("", "/rootDesc.xml"), None);
    assert_eq!(parse_url("ctl/IPConn", None), None);
}
