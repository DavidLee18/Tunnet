//! Inbound stream acceptor: TCP-proxy to the destination in the stream header.
//! Used when a client opens a stream to a subnet/hostname-route target via this gateway.
//!
//! Direct SDK `open_stream("picwmc", 443)` sends this node's mesh hostname in the header.
//! That is not a LAN/hostname-route advertisement; map it (and loopback) to `127.0.0.1`.

use std::net::Ipv4Addr;
use std::sync::Arc;

use tokio::net::TcpStream;
use tunnet_common::policy::{FlowContext, FlowEndpoint, Protocol};

use crate::acl::AclEngine;
use crate::routing::RoutingTable;
use crate::stream::{AcceptedStream, StreamHandler, splice_bidirectional};

pub fn stream_handler(routes: RoutingTable, acl: AclEngine) -> StreamHandler {
    Arc::new(move |accepted| {
        let routes = routes.clone();
        let acl = acl.clone();
        Box::pin(async move {
            handle_accepted(accepted, &routes, &acl).await;
        })
    })
}

/// Authorize a proxied stream against the real flow: the requesting peer as
/// source principal, the LAN/hostname target as destination. Source posture is
/// attested by the initiating node on its own egress; the gateway authorizes
/// the destination.
fn authorize_stream(
    acl: &AclEngine,
    peer_hex: &str,
    dst_ip: Option<Ipv4Addr>,
    dst_port: u16,
) -> bool {
    let flow = FlowContext {
        src: acl.peer_endpoint(peer_hex),
        dst: FlowEndpoint::external(dst_ip),
        protocol: Protocol::Tcp,
        dst_port: Some(dst_port),
        src_posture_ok: true,
    };
    acl.allow_flow(&flow, peer_hex)
}

/// TCP connect host for an inbound stream header, or `None` to refuse.
///
/// The address is where this gateway dials. The optional IP is the destination
/// the ACL evaluates.
#[cfg(test)]
pub(crate) fn resolve_connect_host(host: &str, routes: &RoutingTable) -> Option<String> {
    resolve_stream_target(host, routes).map(|(connect_host, _)| connect_host)
}

fn resolve_stream_target(host: &str, routes: &RoutingTable) -> Option<(String, Option<Ipv4Addr>)> {
    if routes.is_local_stream_target(host) {
        return Some(("127.0.0.1".into(), Some(Ipv4Addr::LOCALHOST)));
    }
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        if routes.is_advertised_destination(&ip) {
            return Some((host.to_string(), Some(ip)));
        }
        return None;
    }
    if let Some(info) = routes.lookup_hostname_route(host) {
        if !routes.is_advertised_hostname(host) {
            return None;
        }
        return Some(if let Some(target) = info.target_ip {
            (target.to_string(), Some(target))
        } else {
            (host.to_string(), None)
        });
    }
    if routes.is_advertised_hostname(host) {
        return Some((host.to_string(), None));
    }
    None
}

async fn handle_accepted(accepted: AcceptedStream, routes: &RoutingTable, acl: &AclEngine) {
    let host = accepted.header.host.clone();
    let port = accepted.header.dst_port;
    let peer_hex = accepted.peer_hex;

    if host == crate::ping::PING_HOST {
        let _ =
            crate::ping::handle_inbound_ping(&accepted.header, accepted.send, accepted.recv).await;
        return;
    }

    let Some((connect_host, dst_ip)) = resolve_stream_target(&host, routes) else {
        tracing::warn!(%peer_hex, %host, port, "refusing stream: destination not routable here");
        return;
    };

    if !authorize_stream(acl, &peer_hex, dst_ip, port) {
        tracing::warn!(%peer_hex, %host, port, "refusing stream: flow policy denies the destination");
        return;
    }

    let addr = format!("{connect_host}:{port}");
    let tcp = match TcpStream::connect(&addr).await {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!(%peer_hex, %addr, ?e, "TCP connect failed for inbound stream");
            return;
        }
    };
    if let Err(e) = tcp.set_nodelay(true) {
        tracing::debug!(?e, "set_nodelay failed");
    }

    tracing::info!(%peer_hex, %addr, "proxying inbound stream to LAN/target");
    let (tcp_read, tcp_write) = tcp.into_split();
    if let Err(e) = splice_bidirectional(accepted.recv, accepted.send, tcp_read, tcp_write).await {
        tracing::debug!(%peer_hex, %addr, ?e, "stream proxy closed");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tunnet_common::policy::{
        Action, DefaultAction, IcmpPolicy, PolicyBundle, PolicyRule, PortRange,
        Protocol as PolProto, RuleScope, Selector,
    };
    use tunnet_common::{DeviceProfile, DnsConfig, PeerEntry};
    use uuid::Uuid;

    fn engine_with(src: Selector, dst: Selector, rule_port: u16) -> AclEngine {
        let routes = RoutingTable::new();
        AclEngine::new(
            crate::acl::SelfIdentity {
                endpoint_hex: "aa".repeat(32),
                ip: Ipv4Addr::new(100, 64, 0, 1),
                tags: vec![],
                network: "net".into(),
            },
            routes,
            PolicyBundle {
                rules: vec![PolicyRule {
                    src,
                    dst,
                    action: Action::Allow,
                    ports: vec![PortRange {
                        start: rule_port,
                        end: rule_port,
                    }],
                    protocol: Some(PolProto::Tcp),
                    priority: 100,
                    order_index: 0,
                    scope: RuleScope::Network,
                    enabled: true,
                    slug: Some("allow-port".into()),
                    src_posture: vec![],
                }],
                ssh_rules: vec![],
                version: 1,
                signature: String::new(),
                default_action: DefaultAction::Deny,
                icmp_policy: IcmpPolicy::Deny,
                postures: Default::default(),
                default_src_posture: vec![],
                posture_enforcement: None,
            },
        )
    }

    #[test]
    fn stream_authorize_enforces_destination_port() {
        let acl = engine_with(Selector::Any, Selector::Any, 443);
        let peer = "bb".repeat(32);
        let lan = Some(Ipv4Addr::new(10, 8, 0, 7));
        assert!(authorize_stream(&acl, &peer, lan, 443));
        assert!(!authorize_stream(&acl, &peer, lan, 22));
        assert!(!authorize_stream(&acl, &peer, lan, 80));
    }

    #[test]
    fn stream_authorize_evaluates_destination_entity_not_self() {
        use ipnet::IpNet;
        let lan: IpNet = "10.8.0.0/16".parse().unwrap();
        let acl = engine_with(Selector::Any, Selector::Cidr(lan), 443);
        let peer = "bb".repeat(32);
        assert!(authorize_stream(
            &acl,
            &peer,
            Some(Ipv4Addr::new(10, 8, 0, 7)),
            443
        ));
        assert!(!authorize_stream(
            &acl,
            &peer,
            Some(Ipv4Addr::new(192, 168, 1, 7)),
            443
        ));
    }

    fn peer(endpoint: &str, ip: &str, hostname: &str) -> PeerEntry {
        PeerEntry {
            ip: ip.parse().unwrap(),
            endpoint_id: endpoint.to_string(),
            hostname: hostname.to_string(),
            tags: vec![],
            ssh_host_key: None,
        }
    }

    fn picwmc_table() -> RoutingTable {
        let table = RoutingTable::new();
        let self_id = "a".repeat(64);
        table.replace(
            &[
                peer(&self_id, "100.92.231.93", "picwmc"),
                peer(&"b".repeat(64), "100.105.214.184", "brcwmc"),
            ],
            &[],
            &[],
            &[],
            &DeviceProfile::default(),
            &DnsConfig::default(),
            "lav",
            Uuid::nil(),
            &self_id,
            1,
        );
        table
    }

    #[test]
    fn sdk_open_stream_to_own_hostname_is_loopback() {
        let table = picwmc_table();
        assert_eq!(
            resolve_connect_host("picwmc", &table).as_deref(),
            Some("127.0.0.1")
        );
        assert_eq!(
            resolve_connect_host("picwmc.lav.tunnet", &table).as_deref(),
            Some("127.0.0.1")
        );
        assert_eq!(
            resolve_connect_host("100.92.231.93", &table).as_deref(),
            Some("127.0.0.1")
        );
        assert_eq!(
            resolve_connect_host("127.0.0.1", &table).as_deref(),
            Some("127.0.0.1")
        );
        assert_eq!(
            resolve_connect_host("localhost", &table).as_deref(),
            Some("127.0.0.1")
        );
    }

    #[test]
    fn other_mesh_hostname_is_refused() {
        let table = picwmc_table();
        assert_eq!(resolve_connect_host("brcwmc", &table), None);
        assert_eq!(resolve_connect_host("8.8.8.8", &table), None);
    }
}
