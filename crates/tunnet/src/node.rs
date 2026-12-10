//! [`TunnetNode`] - embed a Tunnet mesh node in your process.

use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::Arc;

use tokio::sync::{Mutex, mpsc};
use tunnet_core::{
    AgentIdentity, CoreNode, CoreNodeConfig, PersistedState, StatePaths, stream::dial_stream,
};

#[cfg(any(unix, windows))]
use tunnet_core::coordinator::{self, Role, spawn_coord_server};

#[cfg(feature = "managed")]
use crate::enroll::{EnrollConfig, enroll};
use crate::error::{Error, Result};
use crate::listener::{InboundConnection, StreamListener};
use crate::peer::Peer;
use crate::stream::TunnetStream;
use crate::types::StreamHeader;

/// Builder for [`TunnetNode`].
#[derive(Debug, Clone, Default)]
pub struct TunnetNodeBuilder {
    hostname: Option<String>,
    state_dir: Option<String>,
    api_key: Option<String>,
    organization_id: Option<String>,
    network_id: Option<String>,
    control_url: Option<String>,
    management_url: Option<String>,
    standalone: bool,
    poll_secs: Option<u64>,
    process_name: Option<String>,
    runtime: Option<String>,
    /// Advertise and accept `tunnet/tunnel/1` so agent keep-alive can mark this node connected.
    /// Incoming datagrams are drained (no TUN). Default false.
    advertise_datagram_alpn: bool,
}

impl TunnetNodeBuilder {
    /// Set the hostname advertised to the control plane / peers.
    pub fn hostname(mut self, hostname: impl Into<String>) -> Self {
        self.hostname = Some(hostname.into());
        self
    }

    /// Directory for identity and persisted state.
    pub fn state_dir(mut self, dir: impl Into<String>) -> Self {
        self.state_dir = Some(dir.into());
        self
    }

    /// Management API key for auto-enrollment when no identity exists.
    pub fn api_key(mut self, key: impl Into<String>) -> Self {
        self.api_key = Some(key.into());
        self
    }

    /// Organization id for API-key enrollment.
    pub fn organization_id(mut self, id: impl Into<String>) -> Self {
        self.organization_id = Some(id.into());
        self
    }

    /// Network id (UUID) for API-key enrollment.
    pub fn network_id(mut self, id: impl Into<String>) -> Self {
        self.network_id = Some(id.into());
        self
    }

    /// Control plane base URL.
    pub fn control_url(mut self, url: impl Into<String>) -> Self {
        self.control_url = Some(url.into());
        self
    }

    /// Management API base URL.
    pub fn management_url(mut self, url: impl Into<String>) -> Self {
        self.management_url = Some(url.into());
        self
    }

    /// When true, skip the coordinator dance and always create a private endpoint.
    pub fn standalone(mut self, standalone: bool) -> Self {
        self.standalone = standalone;
        self
    }

    /// Control-plane poll interval in seconds (default 30).
    pub fn poll_secs(mut self, secs: u64) -> Self {
        self.poll_secs = Some(secs);
        self
    }

    /// Optional process name metadata.
    pub fn process_name(mut self, name: impl Into<String>) -> Self {
        self.process_name = Some(name.into());
        self
    }

    /// Optional runtime metadata.
    pub fn runtime(mut self, runtime: impl Into<String>) -> Self {
        self.runtime = Some(runtime.into());
        self
    }

    /// Advertise and accept datagram tunnel ALPN (`tunnet/tunnel/1`).
    ///
    /// Agent keep-alive dials that ALPN. Without it, `tunnet status` shows this SDK node
    /// as suspended even while `open_stream` works. There is no TUN: accepted datagrams
    /// are discarded so the QUIC connection stays up.
    pub fn advertise_datagram_alpn(mut self, advertise: bool) -> Self {
        self.advertise_datagram_alpn = advertise;
        self
    }

    /// Resolve paths, enroll if needed, bootstrap the overlay, and return a running node.
    pub async fn start(self) -> Result<TunnetNode> {
        TunnetNode::start(self).await
    }
}

/// A running Tunnet mesh node (coordinator or multi-process client).
pub struct TunnetNode {
    inner: Arc<NodeInner>,
}

enum NodeInner {
    Coordinator {
        node: Arc<CoreNode>,
        listener_rx: Mutex<Option<mpsc::Receiver<InboundConnection>>>,
        _sock_path: PathBuf,
        _router: iroh::protocol::Router,
        _control_driver: Option<tokio::task::JoinHandle<()>>,
    },
    #[cfg(any(unix, windows))]
    Client {
        sock_path: PathBuf,
        _network_id: uuid::Uuid,
    },
}

fn state_files_present(paths: &StatePaths) -> bool {
    paths.state_file().is_file()
        || paths.secrets_file().is_file()
        || paths.secrets_meta_file().is_file()
}

/// Load identity. `NotEnrolled` only when the state dir has no state files.
/// A present file that cannot be unlocked is [`Error::StateLoad`] and keeps
/// the `load_agent` cause. The seal tier is whatever was written; the env
/// var does not unwrap a machine-bound DEK.
fn load_persisted(
    paths: &StatePaths,
    policy: tunnet_core::SealPolicy,
) -> Result<(AgentIdentity, PersistedState, tunnet_core::SealTier)> {
    match tunnet_core::load_agent(paths, policy) {
        Ok(loaded) => Ok(loaded),
        Err(err) if state_files_present(paths) => {
            Err(Error::StateLoad(format!("load_agent: {err:#}")))
        }
        Err(_) => Err(Error::NotEnrolled),
    }
}

impl TunnetNode {
    /// Start building a node.
    pub fn builder() -> TunnetNodeBuilder {
        TunnetNodeBuilder::default()
    }

    async fn start(cfg: TunnetNodeBuilder) -> Result<Self> {
        let paths = StatePaths::resolve(cfg.state_dir.as_deref());
        let policy = tunnet_core::SealPolicy::from_env_and_flag(false);

        let (identity, persisted, _) = match load_persisted(&paths, policy) {
            Ok(loaded) => loaded,
            Err(Error::NotEnrolled) => {
                #[cfg(feature = "managed")]
                {
                    if let (Some(api_key), Some(org_id), Some(network_id)) = (
                        cfg.api_key.as_deref(),
                        cfg.organization_id.as_deref(),
                        cfg.network_id.as_deref(),
                    ) {
                        let control_url = cfg
                            .control_url
                            .clone()
                            .or_else(|| std::env::var("CONTROL_PLANE_URL").ok())
                            .ok_or_else(|| {
                                Error::InvalidConfig(
                                    "control_url is required for API key enrolment".into(),
                                )
                            })?;
                        enroll(EnrollConfig {
                            control_url: Some(control_url),
                            token: None,
                            management_url: cfg.management_url.clone(),
                            api_key: Some(api_key.to_string()),
                            organization_id: Some(org_id.to_string()),
                            network_id: Some(network_id.to_string()),
                            hostname: cfg.hostname.clone(),
                            state_dir: cfg.state_dir.clone(),
                            process_name: cfg.process_name.clone(),
                            runtime: cfg.runtime.clone(),
                        })
                        .await?;
                        load_persisted(&paths, policy).map_err(|err| match err {
                            Error::NotEnrolled => Error::EnrollmentFailed(
                                "enrolment succeeded but identity was not persisted".into(),
                            ),
                            other => other,
                        })?
                    } else {
                        return Err(Error::NotEnrolled);
                    }
                }
                #[cfg(not(feature = "managed"))]
                {
                    let _ = cfg;
                    return Err(Error::NotEnrolled);
                }
            }
            Err(err) => return Err(err),
        };

        let hostname = cfg
            .hostname
            .unwrap_or_else(|| std::env::var("HOSTNAME").unwrap_or_else(|_| "tunnet-sdk".into()));
        let poll_secs = cfg.poll_secs.unwrap_or(30);
        let core_cfg = CoreNodeConfig {
            hostname,
            kind: "sdk",
            agent_version: env!("CARGO_PKG_VERSION"),
            advertise_datagram_alpn: cfg.advertise_datagram_alpn,
            ..Default::default()
        };

        if cfg.standalone {
            return Self::bootstrap_coordinator(
                identity,
                persisted,
                paths,
                core_cfg,
                PathBuf::new(),
                poll_secs,
            )
            .await;
        }

        #[cfg(any(unix, windows))]
        {
            let network_id = persisted
                .primary_network_id()
                .ok_or_else(|| Error::InvalidConfig("no network id in persisted state".into()))?;
            match coordinator::acquire(network_id)
                .await
                .map_err(Error::from_anyhow)?
            {
                Role::Client { sock_path } => {
                    // Coordinator owns the endpoint; this process is a thin IPC client.
                    drop((identity, persisted, paths, core_cfg));
                    Ok(Self {
                        inner: Arc::new(NodeInner::Client {
                            sock_path,
                            _network_id: network_id,
                        }),
                    })
                }
                Role::Coordinator {
                    #[cfg(unix)]
                    listener,
                    #[cfg(windows)]
                    pipe_name,
                    _lock,
                    sock_path,
                } => {
                    let node = Self::bootstrap_coordinator(
                        identity,
                        persisted,
                        paths,
                        core_cfg,
                        sock_path.clone(),
                        poll_secs,
                    )
                    .await?;
                    if let NodeInner::Coordinator { node: core, .. } = &*node.inner {
                        let lock_holder: Arc<coordinator::LockFile> = Arc::new(_lock);
                        std::mem::forget(lock_holder);
                        #[cfg(unix)]
                        spawn_coord_server(listener, core.clone());
                        #[cfg(windows)]
                        spawn_coord_server(pipe_name, core.clone());
                    }
                    Ok(node)
                }
            }
        }
        #[cfg(not(any(unix, windows)))]
        {
            Self::bootstrap_coordinator(
                identity,
                persisted,
                paths,
                core_cfg,
                PathBuf::new(),
                poll_secs,
            )
            .await
        }
    }

    async fn bootstrap_coordinator(
        identity: AgentIdentity,
        persisted: PersistedState,
        paths: StatePaths,
        core_cfg: CoreNodeConfig,
        sock_path: PathBuf,
        poll_secs: u64,
    ) -> Result<Self> {
        // SDK coordinator owns managed control explicitly when present.
        // Direct-only builds have no control transport at all.
        let advertise_datagram_alpn = core_cfg.advertise_datagram_alpn;
        #[cfg(not(feature = "managed"))]
        let _ = poll_secs;
        #[cfg(feature = "managed")]
        let (node, pending) = CoreNode::bootstrap(identity, persisted, paths, core_cfg)
            .await
            .map_err(Error::from_anyhow)?;
        #[cfg(not(feature = "managed"))]
        let node = CoreNode::bootstrap(identity, persisted, paths, core_cfg)
            .await
            .map_err(Error::from_anyhow)?;
        #[cfg(feature = "managed")]
        let control_driver = pending.map(|pending| {
            let ctx = tunnet_core::sync::ManagedDriverCtx::from_node(
                &node,
                node.persisted
                    .primary_network_id()
                    .unwrap_or(uuid::Uuid::nil()),
                node.persisted
                    .primary_network_name()
                    .unwrap_or("tunnet")
                    .to_string(),
                env!("CARGO_PKG_VERSION"),
                poll_secs,
            );
            tunnet_core::sync::spawn_managed_driver(pending, ctx)
        });
        #[cfg(not(feature = "managed"))]
        let control_driver: Option<tokio::task::JoinHandle<()>> = None;
        let node = Arc::new(node);
        let (tx, rx) = mpsc::channel(64);
        let router = spawn_stream_acceptor(node.clone(), tx, advertise_datagram_alpn);
        Ok(Self {
            inner: Arc::new(NodeInner::Coordinator {
                node,
                listener_rx: Mutex::new(Some(rx)),
                _sock_path: sock_path,
                _router: router,
                _control_driver: control_driver,
            }),
        })
    }

    /// Our own endpoint id (hex). Empty string in client mode.
    pub fn endpoint_id(&self) -> String {
        match &*self.inner {
            NodeInner::Coordinator { node, .. } => node.endpoint_id_hex(),
            #[cfg(any(unix, windows))]
            NodeInner::Client { .. } => String::new(),
        }
    }

    /// Our overlay IPv4 address, if this process owns the endpoint.
    pub fn self_ip(&self) -> Option<Ipv4Addr> {
        match &*self.inner {
            NodeInner::Coordinator { node, .. } => Some(node.self_ipv4),
            #[cfg(any(unix, windows))]
            NodeInner::Client { .. } => None,
        }
    }

    /// Whether this process owns the iroh endpoint (coordinator / standalone).
    pub fn is_coordinator(&self) -> bool {
        matches!(&*self.inner, NodeInner::Coordinator { .. })
    }

    /// List peers currently known to the routing table.
    pub async fn list_peers(&self) -> Result<Vec<Peer>> {
        match &*self.inner {
            NodeInner::Coordinator { node, .. } => Ok(node
                .routes
                .peers()
                .into_iter()
                .map(|p| Peer::from_peer_info(p.as_ref()))
                .collect()),
            #[cfg(any(unix, windows))]
            NodeInner::Client { sock_path, .. } => {
                use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
                let mut conn = coordinator::connect_client(sock_path)
                    .await
                    .map_err(Error::from_anyhow)?;
                let req = coordinator::ClientReq::ListPeers;
                let mut buf = serde_json::to_vec(&req).map_err(Error::from_anyhow)?;
                buf.push(b'\n');
                conn.write_all(&buf).await?;
                let mut br = BufReader::new(conn);
                let mut line = String::new();
                br.read_line(&mut line).await?;
                let resp: coordinator::CoordResp =
                    serde_json::from_str(line.trim()).map_err(Error::from_anyhow)?;
                match resp {
                    coordinator::CoordResp::Peers { peers } => {
                        Ok(peers.into_iter().map(Peer::from_peer_lite).collect())
                    }
                    coordinator::CoordResp::Error { message } => Err(Error::Internal(message)),
                    _ => Err(Error::Internal("unexpected coord response".into())),
                }
            }
        }
    }

    /// Open a duplex stream to `host:port` where `host` is a peer overlay IP,
    /// hostname, or endpoint id.
    pub async fn open_stream(&self, host: impl AsRef<str>, port: u16) -> Result<TunnetStream> {
        let host = host.as_ref();
        match &*self.inner {
            NodeInner::Coordinator { node, .. } => {
                let peer = resolve_peer(node, host)
                    .ok_or_else(|| Error::PeerNotFound(host.to_string()))?;
                let (send, recv) = dial_stream(&node.pool, peer.endpoint, port, host.to_string())
                    .await
                    .map_err(Error::stream)?;
                Ok(TunnetStream::from_iroh(send, recv))
            }
            #[cfg(any(unix, windows))]
            NodeInner::Client { sock_path, .. } => {
                use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
                let mut conn = coordinator::connect_client(sock_path)
                    .await
                    .map_err(Error::from_anyhow)?;
                let req = coordinator::ClientReq::OpenStream {
                    host: host.to_string(),
                    port,
                };
                let mut buf = serde_json::to_vec(&req).map_err(Error::from_anyhow)?;
                buf.push(b'\n');
                conn.write_all(&buf).await?;

                let mut br = BufReader::new(&mut conn);
                let mut line = String::new();
                br.read_line(&mut line).await?;
                let resp: coordinator::CoordResp =
                    serde_json::from_str(line.trim()).map_err(Error::from_anyhow)?;
                match resp {
                    coordinator::CoordResp::Ready => {
                        let leftover = br.buffer().to_vec();
                        drop(br);
                        Ok(TunnetStream::from_local(conn, leftover))
                    }
                    coordinator::CoordResp::Error { message } => Err(Error::stream(message)),
                    _ => Err(Error::Internal("unexpected coord response".into())),
                }
            }
        }
    }

    /// Dial `tunnet/tunnel/1` to every known peer so agent keep-alive can mark this
    /// SDK node connected. Safe to call repeatedly; failures are returned as a count.
    ///
    /// Fargate has no TUN, so peers never send overlay packets here. Without this
    /// outbound poke the coordinator shows the node as suspended even while
    /// [`Self::open_stream`] works.
    pub async fn warm_datagram_tunnels(&self) -> usize {
        let NodeInner::Coordinator { node, .. } = &*self.inner else {
            return 0;
        };
        let self_hex = node.endpoint_id_hex();
        let mut ok = 0usize;
        for p in node.routes.peers() {
            if p.endpoint_hex == self_hex {
                continue;
            }
            match node.tunnel_pool.get(p.endpoint).await {
                Ok(_) => {
                    ok += 1;
                    tracing::debug!(peer = %p.hostname, "warmed datagram tunnel");
                }
                Err(e) => {
                    tracing::debug!(peer = %p.hostname, error = %e, "warm datagram tunnel failed");
                }
            }
        }
        ok
    }

    /// Take the inbound stream listener (once).
    ///
    /// Returns [`Error::ListenerUnavailable`] in client mode and
    /// [`Error::ListenerTaken`] if already taken.
    pub async fn stream_listener(&self) -> Result<StreamListener> {
        match &*self.inner {
            NodeInner::Coordinator { listener_rx, .. } => {
                let mut guard = listener_rx.lock().await;
                let rx = guard.take().ok_or(Error::ListenerTaken)?;
                Ok(StreamListener::new(rx))
            }
            #[cfg(any(unix, windows))]
            NodeInner::Client { .. } => Err(Error::ListenerUnavailable),
        }
    }

    /// Best-effort shutdown. Multiple calls are safe.
    pub async fn shutdown(&self) {
        match &*self.inner {
            NodeInner::Coordinator { node, .. } => {
                node.shutdown().await;
            }
            #[cfg(any(unix, windows))]
            NodeInner::Client { .. } => {}
        }
    }

    #[cfg(feature = "send")]
    pub(crate) fn require_coordinator(&self) -> Result<&CoreNode> {
        match &*self.inner {
            NodeInner::Coordinator { node, .. } => Ok(node),
            #[cfg(any(unix, windows))]
            NodeInner::Client { .. } => Err(Error::CoordinatorRequired("send APIs")),
        }
    }

    #[cfg(feature = "serve")]
    pub(crate) fn require_coordinator_serve(&self) -> Result<&CoreNode> {
        match &*self.inner {
            NodeInner::Coordinator { node, .. } => Ok(node),
            #[cfg(any(unix, windows))]
            NodeInner::Client { .. } => Err(Error::CoordinatorRequired("serve APIs")),
        }
    }

    /// Send a local file or directory to a mesh peer.
    #[cfg(feature = "send")]
    pub async fn send_file(
        &self,
        path: impl AsRef<std::path::Path>,
        target: impl AsRef<str>,
        message: Option<String>,
    ) -> Result<Vec<crate::Transfer>> {
        let node = self.require_coordinator()?;
        let records = node
            .send
            .send_file(path.as_ref(), target.as_ref(), message)
            .await
            .map_err(Error::from_anyhow)?;
        Ok(records.into_iter().map(crate::Transfer::from).collect())
    }

    /// Accept a pending inbound transfer offer.
    #[cfg(feature = "send")]
    pub async fn accept_transfer(&self, transfer_id: &str) -> Result<crate::Transfer> {
        let node = self.require_coordinator()?;
        let record = node
            .send
            .accept_pending(transfer_id)
            .await
            .map_err(Error::from_anyhow)?;
        Ok(crate::Transfer::from(record))
    }

    /// Reject a pending inbound transfer offer.
    #[cfg(feature = "send")]
    pub async fn reject_transfer(&self, transfer_id: &str, reason: Option<String>) -> Result<()> {
        let node = self.require_coordinator()?;
        node.send
            .reject_pending(transfer_id, reason)
            .await
            .map_err(Error::from_anyhow)?;
        Ok(())
    }

    /// List pending inbound offers (prompt consent mode).
    #[cfg(feature = "send")]
    pub fn list_pending_transfers(&self) -> Result<Vec<crate::Transfer>> {
        let node = self.require_coordinator()?;
        Ok(node
            .send
            .list_pending()
            .into_iter()
            .map(crate::Transfer::from)
            .collect())
    }

    /// List active and pending transfers.
    #[cfg(feature = "send")]
    pub fn list_transfers(&self) -> Result<Vec<crate::Transfer>> {
        let node = self.require_coordinator()?;
        Ok(node
            .send
            .list_active()
            .into_iter()
            .chain(node.send.list_pending())
            .map(crate::Transfer::from)
            .collect())
    }

    /// Start a TCP or TLS reverse proxy on the mesh IP.
    #[cfg(feature = "serve")]
    #[allow(clippy::too_many_arguments)]
    pub async fn serve(
        &self,
        id: impl Into<String>,
        port: u16,
        protocol: &str,
        internal_hostname: &str,
        certificate_pem: Option<&str>,
        private_key_pem: Option<&str>,
        acl: tunnet_core::ServeAcl,
        target_addr: Option<std::net::SocketAddr>,
    ) -> Result<crate::ServeInfo> {
        let node = self.require_coordinator_serve()?;
        let info = node
            .serves
            .start(
                id.into(),
                port,
                protocol,
                internal_hostname,
                certificate_pem,
                private_key_pem,
                acl,
                target_addr,
                false,
            )
            .await
            .map_err(Error::from_anyhow)?;
        Ok(crate::ServeInfo::from(info))
    }

    /// Stop a serve on `port`.
    #[cfg(feature = "serve")]
    pub async fn stop_serve(&self, port: u16) -> Result<crate::ServeInfo> {
        let node = self.require_coordinator_serve()?;
        let info = node.serves.stop(port).await.map_err(Error::from_anyhow)?;
        Ok(crate::ServeInfo::from(info))
    }

    /// List active serves.
    #[cfg(feature = "serve")]
    pub fn list_serves(&self) -> Result<Vec<crate::ServeInfo>> {
        let node = self.require_coordinator_serve()?;
        Ok(node
            .serves
            .list()
            .into_iter()
            .map(crate::ServeInfo::from)
            .collect())
    }
}

fn resolve_peer(node: &CoreNode, host: &str) -> Option<Arc<tunnet_core::PeerInfo>> {
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        return node.routes.lookup_ip(&ip);
    }
    node.routes
        .lookup_hostname(host)
        .or_else(|| node.routes.lookup_endpoint(host))
}

/// Accept `tunnet/tunnel/1` without a TUN: adopt into the datagram pool and drain
/// payloads so agent keep-alive stays connected.
#[derive(Clone)]
struct DatagramKeepAliveHandler {
    pool: tunnet_core::ConnPool,
}

impl std::fmt::Debug for DatagramKeepAliveHandler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DatagramKeepAliveHandler")
            .finish_non_exhaustive()
    }
}

impl iroh::protocol::ProtocolHandler for DatagramKeepAliveHandler {
    async fn accept(
        &self,
        conn: iroh::endpoint::Connection,
    ) -> std::result::Result<(), iroh::protocol::AcceptError> {
        let peer = conn.remote_id();
        if !self.pool.adopt(peer, conn.clone()).await {
            tracing::debug!(%peer, "datagram keep-alive accept lost tie-break");
            conn.close(0u32.into(), b"tie_break");
            return Ok(());
        }
        tracing::debug!(%peer, "accepted datagram ALPN (no TUN; drain only)");
        while conn.read_datagram().await.is_ok() {}
        Ok(())
    }
}

fn spawn_stream_acceptor(
    node: Arc<CoreNode>,
    inbound_tx: mpsc::Sender<InboundConnection>,
    advertise_datagram_alpn: bool,
) -> iroh::protocol::Router {
    use iroh::protocol::Router;
    use tunnet_core::StreamProtocolHandler;

    let routes = node.routes.clone();
    let handler: tunnet_core::stream::StreamHandler = Arc::new(move |accepted| {
        let tx = inbound_tx.clone();
        let routes = routes.clone();
        Box::pin(async move {
            if accepted.header.host == tunnet_core::ping::PING_HOST {
                let _ = tunnet_core::ping::handle_inbound_ping(
                    &accepted.header,
                    accepted.send,
                    accepted.recv,
                )
                .await;
                return;
            }
            let peer = routes
                .lookup_endpoint(&accepted.peer_hex)
                .map(|p| Peer::from_peer_info(&p))
                .unwrap_or_else(|| Peer::from_endpoint_hex(accepted.peer_hex.clone()));
            let header = StreamHeader::from(accepted.header);
            let stream = TunnetStream::from_iroh(accepted.send, accepted.recv);
            let _ = tx
                .send(InboundConnection {
                    stream,
                    peer,
                    header,
                })
                .await;
        })
    });

    let mut builder = Router::builder(node.endpoint.clone()).accept(
        tunnet_core::TUNNEL_STREAM_ALPN,
        StreamProtocolHandler::new(handler),
    );

    if advertise_datagram_alpn {
        builder = builder.accept(
            tunnet_common::TUNNEL_ALPN,
            DatagramKeepAliveHandler {
                pool: node.tunnel_pool.clone(),
            },
        );
    }

    #[cfg(feature = "send")]
    let builder = {
        use iroh::protocol::{AcceptError, ProtocolHandler};

        #[derive(Clone)]
        struct SendOfferHandler {
            send: tunnet_core::SendManager,
        }
        impl std::fmt::Debug for SendOfferHandler {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.debug_struct("SendOfferHandler").finish_non_exhaustive()
            }
        }
        impl ProtocolHandler for SendOfferHandler {
            async fn accept(
                &self,
                conn: iroh::endpoint::Connection,
            ) -> std::result::Result<(), AcceptError> {
                self.send.handle_offer_connection(conn).await;
                Ok(())
            }
        }

        #[derive(Clone)]
        struct BlobsHandler {
            send: tunnet_core::SendManager,
        }
        impl std::fmt::Debug for BlobsHandler {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.debug_struct("BlobsHandler").finish_non_exhaustive()
            }
        }
        impl ProtocolHandler for BlobsHandler {
            async fn accept(
                &self,
                conn: iroh::endpoint::Connection,
            ) -> std::result::Result<(), AcceptError> {
                self.send.handle_blobs_connection(conn).await;
                Ok(())
            }
        }

        builder
            .accept(
                tunnet_common::SEND_ALPN,
                SendOfferHandler {
                    send: node.send.clone(),
                },
            )
            .accept(
                iroh_blobs::ALPN,
                BlobsHandler {
                    send: node.send.clone(),
                },
            )
    };

    tracing::info!("SDK unified ALPN acceptor started");
    builder.spawn()
}

#[cfg(test)]
mod load_tests {
    use super::{Error, load_persisted};
    use tunnet_core::{
        AgentIdentity, ManagedState, PersistedState, SealPolicy, StatePaths, persist_agent,
    };

    fn plain_policy() -> SealPolicy {
        SealPolicy {
            allow_encrypt: false,
        }
    }

    fn temp_paths() -> (tempfile_dir::Guard, StatePaths) {
        use std::sync::atomic::{AtomicU32, Ordering};
        static N: AtomicU32 = AtomicU32::new(0);
        let n = N.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("tunnet-sdk-load-{n}"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        let paths = StatePaths::from_dir(dir.clone());
        (tempfile_dir::Guard(dir), paths)
    }

    mod tempfile_dir {
        pub struct Guard(pub std::path::PathBuf);
        impl Drop for Guard {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
    }

    fn managed() -> PersistedState {
        PersistedState::Managed(ManagedState {
            control_url: "http://127.0.0.1:9".into(),
            network_name: "lab".into(),
            network_id: uuid::Uuid::nil(),
            organization_id: "org".into(),
            enrolled_at: jiff::Timestamp::from_second(1_700_000_000).expect("timestamp"),
            management_url: None,
            dashboard_url: None,
            local_ui: Default::default(),
        })
    }

    fn assert_public(msg: &str, banned: &[&str]) {
        for secret in banned {
            assert!(!msg.contains(secret), "error text contains a secret value");
        }
        let mut run = 0;
        for c in msg.chars() {
            if c.is_ascii_hexdigit() {
                run += 1;
                assert!(run < 16, "error text contains a hex run");
            } else {
                run = 0;
            }
        }
    }

    fn must_fail(
        result: Result<(AgentIdentity, PersistedState, tunnet_core::SealTier), Error>,
    ) -> Error {
        match result {
            Ok(_) => panic!("expected load to fail"),
            Err(err) => err,
        }
    }

    #[test]
    fn no_state_is_not_enrolled() {
        let (_guard, paths) = temp_paths();
        let err = must_fail(load_persisted(&paths, plain_policy()));
        assert!(matches!(err, Error::NotEnrolled), "{err}");
        assert!(err.to_string().contains("no persisted identity"));
    }

    #[test]
    fn plaintext_roundtrip_keeps_the_seed() {
        let (_guard, paths) = temp_paths();
        let id = AgentIdentity::generate();
        persist_agent(&paths, &id, managed(), plain_policy()).expect("persist");
        let (loaded, _, tier) = load_persisted(&paths, plain_policy()).expect("load");
        assert_eq!(tier, tunnet_core::SealTier::Plaintext);
        assert_eq!(loaded.secret_bytes, id.secret_bytes);
    }

    #[test]
    fn missing_meta_names_the_file() {
        let (_guard, paths) = temp_paths();
        let id = AgentIdentity::generate();
        persist_agent(&paths, &id, managed(), plain_policy()).expect("persist");
        std::fs::remove_file(paths.secrets_meta_file()).expect("remove meta");
        let err = must_fail(load_persisted(&paths, plain_policy()));
        let msg = err.to_string();
        assert!(matches!(err, Error::StateLoad(_)), "{msg}");
        assert!(msg.contains("state.enc.meta"), "{msg}");
        assert!(msg.contains("failed to read"), "{msg}");
        assert_public(&msg, &[&hex_encode(&id.secret_bytes)]);
    }

    #[test]
    fn bad_wrap_is_state_load() {
        let (_guard, paths) = temp_paths();
        let id = AgentIdentity::generate();
        persist_agent(&paths, &id, managed(), plain_policy()).expect("persist");
        std::fs::write(
            paths.secrets_meta_file(),
            r#"{"version":2,"tier":"derived","salt_hex":"00112233445566778899aabbccddeeff","wrapped_dek_hex":"00"}"#,
        )
        .expect("meta");
        let err = must_fail(load_persisted(&paths, plain_policy()));
        let msg = err.to_string();
        assert!(matches!(err, Error::StateLoad(_)), "{msg}");
        assert!(msg.contains("wrapped DEK"), "{msg}");
        assert_public(
            &msg,
            &[
                &hex_encode(&id.secret_bytes),
                "00112233445566778899aabbccddeeff",
            ],
        );
    }

    #[test]
    fn missing_network_id_is_state_load() {
        let (_guard, paths) = temp_paths();
        let id = AgentIdentity::generate();
        persist_agent(&paths, &id, managed(), plain_policy()).expect("persist");
        let mut value: serde_json::Value =
            serde_json::from_slice(&std::fs::read(paths.state_file()).expect("read"))
                .expect("json");
        value.as_object_mut().expect("object").remove("network_id");
        std::fs::write(
            paths.state_file(),
            serde_json::to_vec(&value).expect("bytes"),
        )
        .expect("write");
        let err = must_fail(load_persisted(&paths, plain_policy()));
        let msg = err.to_string();
        assert!(matches!(err, Error::StateLoad(_)), "{msg}");
        assert!(msg.contains("does not match PersistedState"), "{msg}");
        assert!(msg.contains("missing field `network_id`"), "{msg}");
        assert_public(&msg, &[&hex_encode(&id.secret_bytes)]);
    }

    fn hex_encode(bytes: &[u8]) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(bytes.len() * 2);
        for byte in bytes {
            out.push(HEX[(byte >> 4) as usize] as char);
            out.push(HEX[(byte & 0xf) as usize] as char);
        }
        out
    }
}
