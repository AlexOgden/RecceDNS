use std::{
    borrow::Cow,
    future::Future,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{self, Ordering},
    },
    time::Duration,
};

use dashmap::DashMap;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    sync::{Semaphore, broadcast, oneshot},
    time::{Instant, timeout_at},
};

use crate::{io::packet_buffer::PacketBuffer, log_error, network::types::TransportProtocol};

use super::{
    error::DnsError,
    protocol::{DnsPacket, ProtocolError, QueryType, ResultCode},
};

// Type aliases for clarity (UDP specific)
type PendingQueryResult = Result<PacketBuffer, DnsError>;
type QueryResultSender = oneshot::Sender<PendingQueryResult>;
type PendingQueryMap = DashMap<u16, PendingQueryEntry>;

struct PendingQueryEntry {
    expected_addr: SocketAddr,
    token: u64,
    sender: QueryResultSender,
}

// Constants for default settings
const DEFAULT_TIMEOUT: Duration = Duration::from_millis(1500); // Default request timeout (UDP/TCP)
const UDP_BUFFER_SIZE: usize = 512; // Standard DNS UDP buffer size for receiving
const MAX_FATAL_UDP_RECV_ERRORS: u32 = 5;
pub const MAX_TCP_CONNECTIONS_PER_RESOLVER: usize = 4;

/// RAII guard that automatically cleans up pending UDP queries if dropped before completion.
struct PendingQueryGuard<'a> {
    query_id: u16,
    token: u64,
    pending_queries: &'a PendingQueryMap,
    active: bool,
}

impl<'a> PendingQueryGuard<'a> {
    const fn new(query_id: u16, token: u64, pending_queries: &'a PendingQueryMap) -> Self {
        Self {
            query_id,
            token,
            pending_queries,
            active: true,
        }
    }

    const fn defuse(&mut self) {
        self.active = false;
    }
}

impl Drop for PendingQueryGuard<'_> {
    fn drop(&mut self) {
        if self.active {
            let _ = self
                .pending_queries
                .remove_if(&self.query_id, |_, entry| entry.token == self.token);
        }
    }
}

#[repr(align(64))]
struct UdpSocketEntry {
    socket: Arc<UdpSocket>,
    pending_queries: Arc<PendingQueryMap>,
    alive: Arc<atomic::AtomicBool>,
    next_query_token: atomic::AtomicU64,
}

impl UdpSocketEntry {
    async fn bind(index: usize, shutdown_tx: &broadcast::Sender<()>) -> Result<Self, DnsError> {
        let socket = UdpSocket::bind("0.0.0.0:0")
            .await
            .map_err(|e| DnsError::Network {
                context: format!("Failed to bind UDP socket {index}"),
                source: e,
            })?;
        let socket = Arc::new(socket);
        let pending_queries = Arc::new(PendingQueryMap::new());
        let alive = Arc::new(atomic::AtomicBool::new(true));

        spawn_udp_receiver(
            Arc::clone(&socket),
            Arc::clone(&pending_queries),
            Arc::clone(&alive),
            shutdown_tx.subscribe(),
        );

        Ok(Self {
            socket,
            pending_queries,
            alive,
            next_query_token: atomic::AtomicU64::new(1),
        })
    }

    fn allocate_query_id(
        &self,
        expected_addr: SocketAddr,
        tx: QueryResultSender,
    ) -> Result<(u16, u64), DnsError> {
        let start = rand::random::<u16>();
        let token = self.next_query_token.fetch_add(1, Ordering::Relaxed);
        for offset in 0..=u16::MAX {
            let id = start.wrapping_add(offset);
            if let dashmap::Entry::Vacant(vacant) = self.pending_queries.entry(id) {
                vacant.insert(PendingQueryEntry {
                    expected_addr,
                    token,
                    sender: tx,
                });
                return Ok((id, token));
            }
        }
        Err(DnsError::Internal(
            "All query IDs in use for socket".to_string(),
        ))
    }
}

/// Determines if an I/O error returned from UDP `recv_from` is a transient network/connection
/// condition (such as ICMP Port Unreachable notifications on Windows Winsock) rather than a fatal socket failure.
fn is_transient_udp_recv_error(err: &std::io::Error) -> bool {
    // Note: On Windows, WSAECONNRESET (10054) and WSAENETRESET (10052) are delivered to UDP sockets
    // when a previous send triggers an ICMP Port Unreachable packet from an unresponsive resolver.
    matches!(
        err.kind(),
        std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::ConnectionRefused
            | std::io::ErrorKind::NetworkUnreachable
            | std::io::ErrorKind::HostUnreachable
            | std::io::ErrorKind::NetworkDown
            | std::io::ErrorKind::TimedOut
            | std::io::ErrorKind::WouldBlock
            | std::io::ErrorKind::Interrupted
    ) || matches!(
        err.raw_os_error(),
        Some(
            10040   // WSAEMSGSIZE: Datagram too long for receive buffer
            | 10050 // WSAENETDOWN: Network subsystem is down
            | 10051 // WSAENETUNREACH: Network is unreachable
            | 10052 // WSAENETRESET: Network dropped connection on reset (e.g. keep-alive failure)
            | 10053 // WSAECONNABORTED: Software caused connection abort
            | 10054 // WSAECONNRESET: Connection reset by peer (ICMP Port Unreachable on Windows UDP)
            | 10060 // WSAETIMEDOUT: Connection timed out
            | 10061 // WSAECONNREFUSED: Connection refused
            | 10064 // WSAEHOSTDOWN: Host is down
            | 10065 // WSAEHOSTUNREACH: No route to host
        )
    )
}

struct UdpReceiverGuard {
    alive: Arc<atomic::AtomicBool>,
    pending_queries: Arc<PendingQueryMap>,
}

impl Drop for UdpReceiverGuard {
    fn drop(&mut self) {
        self.alive.store(false, Ordering::Release);
        self.pending_queries.clear();
    }
}

fn spawn_udp_receiver(
    socket: Arc<UdpSocket>,
    pending_queries: Arc<PendingQueryMap>,
    alive: Arc<atomic::AtomicBool>,
    mut shutdown_rx: broadcast::Receiver<()>,
) {
    let addr_str = socket
        .local_addr()
        .map_or_else(|_| "unknown".to_string(), |a| a.to_string());

    tokio::spawn(async move {
        let _receiver_guard = UdpReceiverGuard {
            alive,
            pending_queries: Arc::clone(&pending_queries),
        };
        let mut recv_buffer = [0u8; UDP_BUFFER_SIZE];
        let mut consecutive_fatal_errors = 0u32;
        loop {
            tokio::select! {
                biased;
                _ = shutdown_rx.recv() => { break; }
                result = socket.recv_from(&mut recv_buffer) => {
                    match result {
                        Ok((len, src_addr)) => {
                            consecutive_fatal_errors = 0;
                            dispatch_udp_response(&recv_buffer[..len], src_addr, &pending_queries, &addr_str);
                        }
                        Err(e) => {
                            if !is_transient_udp_recv_error(&e) {
                                consecutive_fatal_errors = consecutive_fatal_errors.saturating_add(1);
                                log_error!(format!("ERROR: UDP Recv: {e}"));
                                if consecutive_fatal_errors >= MAX_FATAL_UDP_RECV_ERRORS {
                                    break;
                                }
                                tokio::select! {
                                    biased;
                                    _ = shutdown_rx.recv() => { break; }
                                    () = tokio::time::sleep(Duration::from_millis(25)) => {}
                                }
                            }
                        }
                    }
                }
            }
        }
    });
}

fn dispatch_udp_response(
    raw_data: &[u8],
    src_addr: SocketAddr,
    pending_queries: &PendingQueryMap,
    addr_str: &str,
) {
    // Require a complete 12-byte DNS header with QR=1 (response) before consuming a pending slot.
    if raw_data.len() < 12 || (raw_data[2] & 0x80) == 0 {
        return;
    }

    let query_id = u16::from_be_bytes([raw_data[0], raw_data[1]]);
    let Some((_, entry)) =
        pending_queries.remove_if(&query_id, |_, entry| entry.expected_addr == src_addr)
    else {
        return;
    };

    let Ok(packet_buffer) = PacketBuffer::from_slice(raw_data) else {
        log_error!(format!(
            "Failed UDP set_data (ID: {query_id}) on {addr_str}"
        ));
        let _ = entry.sender.send(Err(DnsError::Internal(
            "UDP Buffer handling error".to_string(),
        )));
        return;
    };

    let _ = entry.sender.send(Ok(packet_buffer));
}

#[cfg(test)]
fn parse_dns_packet(data: &[u8]) -> Result<DnsPacket, DnsError> {
    let mut packet_buffer = PacketBuffer::from_slice(data)
        .map_err(|e| DnsError::Internal(format!("Failed to create PacketBuffer: {e}")))?;
    DnsPacket::from_buffer(&mut packet_buffer)
}

fn parse_dns_packet_owned(data: Vec<u8>) -> Result<DnsPacket, DnsError> {
    let mut packet_buffer = PacketBuffer::from_vec(data)
        .map_err(|e| DnsError::Internal(format!("Failed to create PacketBuffer: {e}")))?;
    DnsPacket::from_buffer_answers_only(&mut packet_buffer)
}

fn format_query_domain(domain: &str, query_type: QueryType) -> Cow<'_, str> {
    if query_type == QueryType::PTR {
        if let Ok(ipv4) = domain.parse::<Ipv4Addr>() {
            return Cow::Owned(crate::network::util::ipv4_to_ptr(ipv4));
        }
        if let Ok(ipv6) = domain.parse::<Ipv6Addr>() {
            return Cow::Owned(crate::network::util::ipv6_to_ptr(&ipv6));
        }
    }
    Cow::Borrowed(domain)
}

fn expected_query_name(domain: &str, query_type: QueryType) -> Cow<'_, str> {
    let clean_domain = domain.strip_suffix('.').unwrap_or(domain);
    format_query_domain(clean_domain, query_type)
}

#[cfg(test)]
fn serialize_query(
    query_id: u16,
    domain: &str,
    query_type: QueryType,
    recursion: bool,
) -> Result<PacketBuffer, DnsError> {
    let qname = expected_query_name(domain, query_type);
    serialize_query_for_qname(query_id, &qname, query_type, recursion)
}

fn serialize_query_for_qname(
    query_id: u16,
    qname: &str,
    query_type: QueryType,
    recursion: bool,
) -> Result<PacketBuffer, DnsError> {
    if qname.is_empty() {
        return Err(DnsError::InvalidData(
            "Domain name cannot be empty".to_owned(),
        ));
    }

    if qname.len() > 253 {
        return Err(DnsError::InvalidData(format!(
            "Domain name exceeds maximum length of 253 characters: {qname}"
        )));
    }

    let mut buffer = PacketBuffer::new();
    let [id_hi, id_lo] = query_id.to_be_bytes();
    let header_bytes = [id_hi, id_lo, u8::from(recursion), 0, 0, 1, 0, 0, 0, 0, 0, 0];
    buffer
        .write_slice(&header_bytes)
        .map_err(|e| DnsError::Internal(format!("Failed to write DNS header: {e}")))?;

    buffer
        .write_qname(qname)
        .map_err(|e| DnsError::InvalidData(format!("Failed to encode QNAME: {e}")))?;

    buffer
        .write_u16(query_type as u16)
        .map_err(|e| DnsError::Internal(format!("Failed to write QTYPE: {e}")))?;

    buffer
        .write_u16(1)
        .map_err(|e| DnsError::Internal(format!("Failed to write QCLASS: {e}")))?;

    Ok(buffer)
}

async fn io_timeout<F, T>(
    deadline: Instant,
    target: SocketAddr,
    action_name: &str,
    future: F,
) -> Result<T, DnsError>
where
    F: Future<Output = std::io::Result<T>>,
{
    match timeout_at(deadline, future).await {
        Ok(Ok(val)) => Ok(val),
        Ok(Err(e)) => Err(DnsError::Network {
            context: format!("Failed to {action_name} {target}"),
            source: e,
        }),
        Err(_) => Err(DnsError::Timeout(target)),
    }
}

enum TcpExchangeError {
    StaleConnection(DnsError),
    Other(DnsError),
}

impl TcpExchangeError {
    fn into_dns_error(self) -> DnsError {
        match self {
            Self::StaleConnection(err) | Self::Other(err) => err,
        }
    }
}

async fn io_timeout_stale<F, T>(
    deadline: Instant,
    target: SocketAddr,
    action_name: &str,
    future: F,
) -> Result<T, TcpExchangeError>
where
    F: Future<Output = std::io::Result<T>>,
{
    match timeout_at(deadline, future).await {
        Ok(Ok(val)) => Ok(val),
        Ok(Err(e)) => Err(TcpExchangeError::StaleConnection(DnsError::Network {
            context: format!("Failed to {action_name} {target}"),
            source: e,
        })),
        Err(_) => Err(TcpExchangeError::Other(DnsError::Timeout(target))),
    }
}

fn is_tcp_stream_usable(stream: &TcpStream) -> bool {
    let mut probe = [0u8; 1];
    matches!(
        stream.try_read(&mut probe),
        Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock
    )
}

async fn connect_tcp_stream(
    dns_resolver: SocketAddr,
    deadline: Instant,
) -> Result<TcpStream, DnsError> {
    let stream = io_timeout(
        deadline,
        dns_resolver,
        "connect to",
        TcpStream::connect(dns_resolver),
    )
    .await?;
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

struct TcpEndpointPool {
    semaphore: Semaphore,
    idle: std::sync::Mutex<Vec<TcpStream>>,
}

impl TcpEndpointPool {
    fn new() -> Self {
        Self {
            semaphore: Semaphore::new(MAX_TCP_CONNECTIONS_PER_RESOLVER),
            idle: std::sync::Mutex::new(Vec::with_capacity(MAX_TCP_CONNECTIONS_PER_RESOLVER)),
        }
    }

    fn pop_usable(&self) -> Option<TcpStream> {
        let mut guard = self
            .idle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while let Some(stream) = guard.pop() {
            if is_tcp_stream_usable(&stream) {
                return Some(stream);
            }
        }
        None
    }

    fn push_idle(&self, stream: TcpStream) {
        let mut guard = self
            .idle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.len() < MAX_TCP_CONNECTIONS_PER_RESOLVER {
            guard.push(stream);
        }
    }
}

#[repr(align(64))]
struct CachePadded<T>(T);

struct ResolverInner {
    udp_entries: Box<[UdpSocketEntry]>,
    tcp_pools: DashMap<SocketAddr, Arc<TcpEndpointPool>>,
    next_udp_socket_index: CachePadded<atomic::AtomicUsize>,
    shutdown_tx: broadcast::Sender<()>,
}

impl ResolverInner {
    fn shutdown_inner(&self) {
        for entry in &self.udp_entries {
            entry.alive.store(false, Ordering::Release);
        }
        let _ = self.shutdown_tx.send(());
        for entry in &self.udp_entries {
            entry.pending_queries.clear();
        }
        for pool in &self.tcp_pools {
            pool.value().semaphore.close();
        }
        self.tcp_pools.clear();
    }
}

impl Drop for ResolverInner {
    fn drop(&mut self) {
        self.shutdown_inner();
    }
}

#[derive(Clone)]
pub struct AsyncResolver {
    inner: Arc<ResolverInner>,
}

impl AsyncResolver {
    pub async fn new(udp_pool_size: Option<usize>) -> Result<Self, DnsError> {
        let default_pool_size = crate::cpu::count().clamp(4, 16);
        let pool_size = udp_pool_size.map_or(default_pool_size, |s| s.clamp(1, 16));

        let (shutdown_tx, _) = broadcast::channel(1);
        let mut udp_entries = Vec::with_capacity(pool_size);

        for i in 0..pool_size {
            udp_entries.push(UdpSocketEntry::bind(i, &shutdown_tx).await?);
        }

        Ok(Self {
            inner: Arc::new(ResolverInner {
                udp_entries: udp_entries.into_boxed_slice(),
                tcp_pools: DashMap::new(),
                next_udp_socket_index: CachePadded(atomic::AtomicUsize::new(0)),
                shutdown_tx,
            }),
        })
    }

    const fn should_evict_tcp_stream(err: &DnsError) -> bool {
        matches!(
            err,
            DnsError::Network { .. }
                | DnsError::Timeout(_)
                | DnsError::ProtocolData(_)
                | DnsError::InvalidData(_)
                | DnsError::Internal(_)
        )
    }

    fn validate_response(
        response: &DnsPacket,
        expected_id: u16,
        expected_qname: &str,
        expected_qtype: QueryType,
    ) -> Result<(), DnsError> {
        if response.header.id != expected_id {
            return Err(DnsError::InvalidData(format!(
                "DNS: Response ID {} does not match query ID {expected_id}",
                response.header.id
            )));
        }

        if !response.header.response {
            return Err(DnsError::ProtocolData(ProtocolError::NotAResponse));
        }

        if let Some(question) = response.questions.first() {
            let actual_name = question.name.strip_suffix('.').unwrap_or(&question.name);
            if !actual_name.eq_ignore_ascii_case(expected_qname) || question.qtype != expected_qtype
            {
                return Err(DnsError::ProtocolData(ProtocolError::QuestionMismatch {
                    expected: format!("{expected_qname} {expected_qtype:?}"),
                    actual: format!("{} {:?}", question.name, question.qtype),
                }));
            }
        } else if !matches!(
            response.header.rescode,
            ResultCode::FORMERR | ResultCode::NOTIMP
        ) {
            return Err(DnsError::ProtocolData(
                ProtocolError::UnexpectedQuestionCount(0),
            ));
        }

        Ok(())
    }

    pub async fn resolve(
        &self,
        dns_resolver: SocketAddr,
        domain: &str,
        query_type: &QueryType,
        protocol: &TransportProtocol,
        recursion: bool,
    ) -> Result<DnsPacket, DnsError> {
        self.resolve_with_timeout(
            dns_resolver,
            domain,
            query_type,
            protocol,
            recursion,
            DEFAULT_TIMEOUT,
        )
        .await
    }

    pub async fn resolve_with_timeout(
        &self,
        dns_resolver: SocketAddr,
        domain: &str,
        query_type: &QueryType,
        protocol: &TransportProtocol,
        recursion: bool,
        timeout_duration: Duration,
    ) -> Result<DnsPacket, DnsError> {
        match protocol {
            TransportProtocol::UDP => {
                self.resolve_udp(
                    dns_resolver,
                    domain,
                    query_type,
                    recursion,
                    timeout_duration,
                )
                .await
            }
            TransportProtocol::TCP => {
                self.resolve_tcp(
                    dns_resolver,
                    domain,
                    query_type,
                    recursion,
                    timeout_duration,
                )
                .await
            }
        }
    }

    fn select_live_udp_entry(&self) -> Result<&UdpSocketEntry, DnsError> {
        let count = self.inner.udp_entries.len();
        let start = self
            .inner
            .next_udp_socket_index
            .0
            .fetch_add(1, Ordering::Relaxed);
        for offset in 0..count {
            let entry = &self.inner.udp_entries[(start.wrapping_add(offset)) % count];
            if entry.alive.load(Ordering::Acquire) {
                return Ok(entry);
            }
        }
        Err(DnsError::Internal(
            "No live UDP resolver sockets available".to_string(),
        ))
    }

    async fn resolve_udp(
        &self,
        dns_resolver: SocketAddr,
        domain: &str,
        query_type: &QueryType,
        recursion: bool,
        timeout_duration: Duration,
    ) -> Result<DnsPacket, DnsError> {
        let deadline = Instant::now()
            .checked_add(timeout_duration)
            .ok_or_else(|| DnsError::InvalidData("Timeout duration overflow".to_string()))?;
        let expected_qname = expected_query_name(domain, *query_type);

        let entry = self.select_live_udp_entry()?;

        let (tx, rx) = oneshot::channel::<PendingQueryResult>();
        let (query_id, token) = entry.allocate_query_id(dns_resolver, tx)?;
        let mut guard = PendingQueryGuard::new(query_id, token, &entry.pending_queries);

        let request_buffer =
            serialize_query_for_qname(query_id, &expected_qname, *query_type, recursion)?;

        match timeout_at(
            deadline,
            entry
                .socket
                .send_to(request_buffer.get_buffer_to_pos(), dns_resolver),
        )
        .await
        {
            Ok(Ok(_)) => {}
            Ok(Err(e)) => {
                return Err(DnsError::Network {
                    context: format!("UDP: Failed to send query to {dns_resolver}"),
                    source: e,
                });
            }
            Err(_) => return Err(DnsError::Timeout(dns_resolver)),
        }
        drop(request_buffer);

        let mut response_buffer = match timeout_at(deadline, rx).await {
            Ok(Ok(result)) => {
                guard.defuse();
                result?
            }
            Ok(Err(_)) => {
                return Err(DnsError::Internal(
                    "UDP: Resolver receiver task channel closed unexpectedly".to_string(),
                ));
            }
            Err(_) => return Err(DnsError::Timeout(dns_resolver)),
        };

        // Check TC=1 (bit 1 of header byte 2) before full packet parsing so truncated RRs
        // trigger a transparent TCP retry instead of failing mid-record parse.
        let truncated = response_buffer
            .get_byte(2)
            .is_ok_and(|flags| (flags & 0x02) != 0);
        if truncated {
            drop(response_buffer);
            drop(guard);
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(DnsError::Timeout(dns_resolver));
            }
            return Box::pin(self.resolve_tcp(
                dns_resolver,
                domain,
                query_type,
                recursion,
                remaining,
            ))
            .await;
        }

        let response = DnsPacket::from_buffer_answers_only(&mut response_buffer)?;

        Self::validate_response(&response, query_id, &expected_qname, *query_type)?;
        Self::process_dns_result(response)
    }

    async fn resolve_tcp(
        &self,
        dns_resolver: SocketAddr,
        domain: &str,
        query_type: &QueryType,
        recursion: bool,
        timeout_duration: Duration,
    ) -> Result<DnsPacket, DnsError> {
        let deadline = Instant::now()
            .checked_add(timeout_duration)
            .ok_or_else(|| DnsError::InvalidData("Timeout duration overflow".to_string()))?;
        let expected_qname = expected_query_name(domain, *query_type);
        let query_id = rand::random::<u16>();
        let framed_request = {
            let request_buffer =
                serialize_query_for_qname(query_id, &expected_qname, *query_type, recursion)?;
            let request_bytes = request_buffer.get_buffer_to_pos();
            let query_len = u16::try_from(request_bytes.len()).map_err(|_| {
                DnsError::InvalidData("TCP: Query data length exceeds 65535 bytes".to_string())
            })?;
            if query_len == 0 {
                return Err(DnsError::InvalidData(
                    "TCP: Serialized query data is empty".to_string(),
                ));
            }
            let mut framed = Vec::with_capacity(2 + request_bytes.len());
            framed.extend_from_slice(&query_len.to_be_bytes());
            framed.extend_from_slice(request_bytes);
            framed
        };

        let endpoint_pool = self.inner.tcp_pools.get(&dns_resolver).map_or_else(
            || {
                self.inner
                    .tcp_pools
                    .entry(dns_resolver)
                    .or_insert_with(|| Arc::new(TcpEndpointPool::new()))
                    .value()
                    .clone()
            },
            |existing| Arc::clone(existing.value()),
        );
        let _permit = timeout_at(deadline, endpoint_pool.semaphore.acquire())
            .await
            .map_err(|_| DnsError::Timeout(dns_resolver))?
            .map_err(|_| DnsError::Internal("TCP connection pool closed".to_string()))?;

        if let Some(mut reused_stream) = endpoint_pool.pop_usable() {
            match Self::exchange_tcp(
                &mut reused_stream,
                dns_resolver,
                query_id,
                &expected_qname,
                *query_type,
                &framed_request,
                deadline,
            )
            .await
            {
                Ok(packet) => {
                    endpoint_pool.push_idle(reused_stream);
                    return Ok(packet);
                }
                Err(TcpExchangeError::StaleConnection(_)) => {
                    // Server closed idle stream between pop check and read; fall through to fresh dial.
                    drop(reused_stream);
                }
                Err(TcpExchangeError::Other(err)) => {
                    if !Self::should_evict_tcp_stream(&err) {
                        endpoint_pool.push_idle(reused_stream);
                    }
                    return Err(err);
                }
            }
        }

        let mut fresh_stream = connect_tcp_stream(dns_resolver, deadline).await?;
        let result = Self::exchange_tcp(
            &mut fresh_stream,
            dns_resolver,
            query_id,
            &expected_qname,
            *query_type,
            &framed_request,
            deadline,
        )
        .await
        .map_err(TcpExchangeError::into_dns_error);

        if !result
            .as_ref()
            .err()
            .is_some_and(Self::should_evict_tcp_stream)
        {
            endpoint_pool.push_idle(fresh_stream);
        }

        result
    }

    async fn exchange_tcp(
        stream: &mut TcpStream,
        dns_resolver: SocketAddr,
        query_id: u16,
        expected_qname: &str,
        expected_qtype: QueryType,
        framed_request: &[u8],
        deadline: Instant,
    ) -> Result<DnsPacket, TcpExchangeError> {
        io_timeout_stale(
            deadline,
            dns_resolver,
            "write request to",
            stream.write_all(framed_request),
        )
        .await?;

        let mut response_len_buf = [0u8; 2];
        io_timeout_stale(
            deadline,
            dns_resolver,
            "read response length from",
            stream.read_exact(&mut response_len_buf),
        )
        .await?;

        let response_len = usize::from(u16::from_be_bytes(response_len_buf));
        if response_len == 0 {
            return Err(TcpExchangeError::Other(DnsError::InvalidData(
                "TCP: Received zero length response".to_string(),
            )));
        }

        let mut response_body = vec![0u8; response_len];
        io_timeout(
            deadline,
            dns_resolver,
            "read response from",
            stream.read_exact(&mut response_body),
        )
        .await
        .map_err(TcpExchangeError::Other)?;

        let response_packet =
            parse_dns_packet_owned(response_body).map_err(TcpExchangeError::Other)?;
        Self::validate_response(&response_packet, query_id, expected_qname, expected_qtype)
            .map_err(TcpExchangeError::Other)?;

        Self::process_dns_result(response_packet).map_err(TcpExchangeError::Other)
    }

    fn process_dns_result(query_result: DnsPacket) -> Result<DnsPacket, DnsError> {
        match query_result.header.rescode {
            ResultCode::NOERROR => {
                if query_result.answers.is_empty()
                    && query_result
                        .questions
                        .first()
                        .is_none_or(|q| q.qtype != QueryType::SOA)
                {
                    Err(DnsError::NoRecordsFound)
                } else {
                    Ok(query_result)
                }
            }
            ResultCode::NXDOMAIN => Err(DnsError::NonExistentDomain),
            ResultCode::FORMERR => Err(DnsError::ProtocolData(ProtocolError::FormatError)),
            other => Err(DnsError::Nameserver(other)),
        }
    }

    pub fn shutdown(&self) {
        self.inner.shutdown_inner();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::protocol::{DnsQuestion, RData, ResourceRecord};

    #[tokio::test]
    async fn test_pool_size_clamping() {
        // Requested 4096 sockets must be clamped to 16
        let resolver = AsyncResolver::new(Some(4096)).await.unwrap();
        assert_eq!(resolver.inner.udp_entries.len(), 16);

        // Requested 0 sockets must be clamped to 1
        let resolver_zero = AsyncResolver::new(Some(0)).await.unwrap();
        assert_eq!(resolver_zero.inner.udp_entries.len(), 1);

        // Default pool size (None) must be between 4 and 16
        let resolver_default = AsyncResolver::new(None).await.unwrap();
        assert!(
            resolver_default.inner.udp_entries.len() >= 4
                && resolver_default.inner.udp_entries.len() <= 16
        );
    }

    #[tokio::test]
    async fn test_atomic_query_id_allocation() {
        let entry = UdpSocketEntry {
            socket: Arc::new(UdpSocket::bind("0.0.0.0:0").await.unwrap()),
            pending_queries: Arc::new(DashMap::new()),
            alive: Arc::new(atomic::AtomicBool::new(true)),
            next_query_token: atomic::AtomicU64::new(1),
        };

        // Allocate 100 query IDs concurrently
        let mut handles = Vec::new();
        let entry_arc = Arc::new(entry);
        let target: SocketAddr = "127.0.0.1:53".parse().unwrap();

        for _ in 0..100 {
            let entry_clone = entry_arc.clone();
            handles.push(tokio::spawn(async move {
                let (tx, _rx) = oneshot::channel();
                entry_clone.allocate_query_id(target, tx).unwrap().0
            }));
        }

        let mut allocated_ids = std::collections::HashSet::new();
        for handle in handles {
            let id = handle.await.unwrap();
            assert!(
                allocated_ids.insert(id),
                "Duplicate query ID allocated: {id}"
            );
        }
        assert_eq!(allocated_ids.len(), 100);
    }

    #[tokio::test]
    async fn test_cloned_resolver_not_killed_on_drop() {
        // Set up a mock UDP DNS server that responds to any query with a valid NOERROR A record
        let mock_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mock_addr = mock_socket.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            loop {
                let Ok((len, src)) = mock_socket.recv_from(&mut buf).await else {
                    break;
                };
                if len >= 12 {
                    let id = u16::from_be_bytes([buf[0], buf[1]]);
                    let mut response = DnsPacket::new();
                    response.header.id = id;
                    response.header.response = true;
                    response.header.rescode = ResultCode::NOERROR;
                    response
                        .questions
                        .push(DnsQuestion::new("example.com".to_string(), QueryType::A));
                    response.answers.push(ResourceRecord {
                        name: "example.com".to_string(),
                        class: 1,
                        ttl: 300,
                        data: RData::A(Ipv4Addr::new(93, 184, 216, 34)),
                    });
                    let mut pb = PacketBuffer::new();
                    if response.write(&mut pb).is_ok() {
                        let _ = mock_socket.send_to(pb.get_buffer_to_pos(), src).await;
                    }
                }
            }
        });

        let resolver = AsyncResolver::new(Some(1)).await.unwrap();

        // Clone the resolver and immediately drop the clone
        let clone = resolver.clone();
        drop(clone);

        // Resolving on the original resolver MUST succeed and not hang or fail
        let res = resolver
            .resolve(
                mock_addr,
                "example.com",
                &QueryType::A,
                &TransportProtocol::UDP,
                true,
            )
            .await;

        server_task.abort();

        assert!(
            res.is_ok(),
            "Resolving after clone drop failed: {:?}",
            res.err()
        );
        let packet = res.unwrap();
        assert_eq!(packet.answers.len(), 1);
    }

    #[tokio::test]
    async fn test_cloned_resolver_multi_task_concurrent_drop() {
        let mock_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mock_addr = mock_socket.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            loop {
                let Ok((len, src)) = mock_socket.recv_from(&mut buf).await else {
                    break;
                };
                if len >= 12 {
                    let id = u16::from_be_bytes([buf[0], buf[1]]);
                    let mut response = DnsPacket::new();
                    response.header.id = id;
                    response.header.response = true;
                    response.header.rescode = ResultCode::NOERROR;
                    response.questions.push(DnsQuestion::new(
                        "concurrent.test".to_string(),
                        QueryType::A,
                    ));
                    response.answers.push(ResourceRecord {
                        name: "concurrent.test".to_string(),
                        class: 1,
                        ttl: 300,
                        data: RData::A(Ipv4Addr::new(1, 2, 3, 4)),
                    });
                    let mut pb = PacketBuffer::new();
                    if response.write(&mut pb).is_ok() {
                        let _ = mock_socket.send_to(pb.get_buffer_to_pos(), src).await;
                    }
                }
            }
        });

        let resolver = AsyncResolver::new(Some(2)).await.unwrap();

        let mut handles = Vec::new();
        for _ in 0..20 {
            let clone = resolver.clone();
            handles.push(tokio::spawn(async move {
                tokio::task::yield_now().await;
                drop(clone);
            }));
        }

        for h in handles {
            h.await.unwrap();
        }

        // Resolving on the original resolver MUST still succeed
        let res = resolver
            .resolve(
                mock_addr,
                "concurrent.test",
                &QueryType::A,
                &TransportProtocol::UDP,
                true,
            )
            .await;

        server_task.abort();

        assert!(
            res.is_ok(),
            "Resolving after multi-task clone drop failed: {:?}",
            res.err()
        );
    }

    #[tokio::test]
    async fn test_resolver_shutdown_idempotent() {
        let resolver = AsyncResolver::new(Some(1)).await.unwrap();
        resolver.shutdown();
        resolver.shutdown();
        drop(resolver);
    }

    #[tokio::test]
    async fn test_resolve_with_timeout_times_out() {
        let non_responding_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let non_responding_addr = non_responding_socket.local_addr().unwrap();

        let resolver = AsyncResolver::new(Some(1)).await.unwrap();
        let start = std::time::Instant::now();
        let short_timeout = Duration::from_millis(40);

        let res = resolver
            .resolve_with_timeout(
                non_responding_addr,
                "timeout.test",
                &QueryType::A,
                &TransportProtocol::UDP,
                true,
                short_timeout,
            )
            .await;

        let elapsed = start.elapsed();
        assert!(matches!(res, Err(DnsError::Timeout(_))));
        assert!(elapsed < Duration::from_millis(500));
    }

    #[tokio::test]
    async fn test_resolve_with_timeout_succeeds() {
        let mock_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mock_addr = mock_socket.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            if let Ok((len, src)) = mock_socket.recv_from(&mut buf).await
                && len >= 12
            {
                let id = u16::from_be_bytes([buf[0], buf[1]]);
                let mut response = DnsPacket::new();
                response.header.id = id;
                response.header.response = true;
                response.header.rescode = ResultCode::NOERROR;
                response
                    .questions
                    .push(DnsQuestion::new("fast.test".to_string(), QueryType::A));
                response.answers.push(ResourceRecord {
                    name: "fast.test".to_string(),
                    class: 1,
                    ttl: 300,
                    data: RData::A(Ipv4Addr::new(1, 2, 3, 4)),
                });
                let mut pb = PacketBuffer::new();
                if response.write(&mut pb).is_ok() {
                    let _ = mock_socket.send_to(pb.get_buffer_to_pos(), src).await;
                }
            }
        });

        let resolver = AsyncResolver::new(Some(1)).await.unwrap();
        let res = resolver
            .resolve_with_timeout(
                mock_addr,
                "fast.test",
                &QueryType::A,
                &TransportProtocol::UDP,
                true,
                Duration::from_millis(500),
            )
            .await;

        server_task.abort();
        assert!(res.is_ok());
    }

    #[test]
    fn test_format_query_domain() {
        assert_eq!(
            format_query_domain("example.com", QueryType::A),
            "example.com"
        );
        assert_eq!(
            format_query_domain("192.0.2.1", QueryType::PTR),
            "1.2.0.192.in-addr.arpa"
        );
        assert_eq!(
            format_query_domain("2001:db8::1", QueryType::PTR),
            "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa"
        );
        assert_eq!(
            format_query_domain("not-an-ip", QueryType::PTR),
            "not-an-ip"
        );
    }

    #[test]
    fn test_serialize_query_direct_wire_format() {
        assert!(serialize_query(1, "", QueryType::A, true).is_err());
        let long_domain = "a".repeat(254);
        assert!(serialize_query(1, &long_domain, QueryType::A, true).is_err());

        // Test normal domain
        let mut valid_query_buffer =
            serialize_query(42, "example.com", QueryType::A, true).unwrap();
        valid_query_buffer.set_pos(0).unwrap();
        let packet = DnsPacket::from_buffer(&mut valid_query_buffer).unwrap();
        assert_eq!(packet.header.id, 42);
        assert!(packet.header.recursion_desired);
        assert_eq!(packet.questions.len(), 1);
        assert_eq!(packet.questions[0].name, "example.com");
        assert_eq!(packet.questions[0].qtype, QueryType::A);
        assert_eq!(packet.questions[0].qclass, 1);

        // Test trailing dot
        let mut trailing_dot_buffer =
            serialize_query(43, "example.com.", QueryType::A, false).unwrap();
        trailing_dot_buffer.set_pos(0).unwrap();
        let packet_trailing = DnsPacket::from_buffer(&mut trailing_dot_buffer).unwrap();
        assert_eq!(packet_trailing.header.id, 43);
        assert!(!packet_trailing.header.recursion_desired);
        assert_eq!(packet_trailing.questions.len(), 1);
        assert_eq!(packet_trailing.questions[0].name, "example.com");

        // Test 63-byte label boundary (valid)
        let label_63 = "a".repeat(63);
        let domain_63 = format!("{label_63}.com");
        assert!(serialize_query(44, &domain_63, QueryType::A, true).is_ok());

        // Test 64-byte label boundary (rejected)
        let label_64 = "a".repeat(64);
        let domain_64 = format!("{label_64}.com");
        assert!(serialize_query(45, &domain_64, QueryType::A, true).is_err());
    }

    #[test]
    fn test_udp_socket_entry_alignment() {
        use std::mem::align_of;
        assert_eq!(align_of::<UdpSocketEntry>(), 64);
    }

    #[test]
    fn test_dispatch_udp_response_short_packet() {
        let pending = DashMap::new();
        let src: SocketAddr = "127.0.0.1:53".parse().unwrap();
        // Packets shorter than 2 bytes should be discarded without panicking
        dispatch_udp_response(&[0], src, &pending, "127.0.0.1:53");
        assert!(pending.is_empty());
    }

    #[test]
    fn test_is_transient_udp_recv_error_kinds() {
        let transient_kinds = [
            std::io::ErrorKind::ConnectionReset,
            std::io::ErrorKind::ConnectionAborted,
            std::io::ErrorKind::ConnectionRefused,
            std::io::ErrorKind::NetworkUnreachable,
            std::io::ErrorKind::HostUnreachable,
            std::io::ErrorKind::NetworkDown,
            std::io::ErrorKind::TimedOut,
            std::io::ErrorKind::WouldBlock,
            std::io::ErrorKind::Interrupted,
        ];

        for kind in transient_kinds {
            let err = std::io::Error::from(kind);
            assert!(
                is_transient_udp_recv_error(&err),
                "ErrorKind {kind:?} should be transient"
            );
        }

        let non_transient_kinds = [
            std::io::ErrorKind::PermissionDenied,
            std::io::ErrorKind::NotFound,
            std::io::ErrorKind::AlreadyExists,
            std::io::ErrorKind::InvalidInput,
        ];

        for kind in non_transient_kinds {
            let err = std::io::Error::from(kind);
            assert!(
                !is_transient_udp_recv_error(&err),
                "ErrorKind {kind:?} should not be transient"
            );
        }
    }

    #[test]
    fn test_is_transient_udp_recv_error_os_codes() {
        // Windows Winsock transient error codes:
        // 10040 (WSAEMSGSIZE), 10050 (WSAENETDOWN), 10051 (WSAENETUNREACH),
        // 10052 (WSAENETRESET), 10053 (WSAECONNABORTED), 10054 (WSAECONNRESET),
        // 10060 (WSAETIMEDOUT), 10061 (WSAECONNREFUSED), 10064 (WSAEHOSTDOWN), 10065 (WSAEHOSTUNREACH)
        let transient_codes = [
            10040, 10050, 10051, 10052, 10053, 10054, 10060, 10061, 10064, 10065,
        ];

        for code in transient_codes {
            let err = std::io::Error::from_raw_os_error(code);
            assert!(
                is_transient_udp_recv_error(&err),
                "OS error code {code} should be transient"
            );
        }

        let non_transient_codes = [
            5, /* ERROR_ACCESS_DENIED */
            2, /* ERROR_FILE_NOT_FOUND */
        ];
        for code in non_transient_codes {
            let err = std::io::Error::from_raw_os_error(code);
            assert!(
                !is_transient_udp_recv_error(&err),
                "OS error code {code} should not be transient"
            );
        }
    }

    #[tokio::test]
    async fn test_udp_spoofed_source_ignored_legitimate_succeeds() {
        let legit_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let legit_addr = legit_socket.local_addr().unwrap();
        let attacker_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();

        let server_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            if let Ok((len, src)) = legit_socket.recv_from(&mut buf).await
                && len >= 12
            {
                let id = u16::from_be_bytes([buf[0], buf[1]]);

                // Attacker sends a spoofed response with matching query ID first
                let mut spoof = DnsPacket::new();
                spoof.header.id = id;
                spoof.header.response = true;
                spoof.header.rescode = ResultCode::NOERROR;
                spoof
                    .questions
                    .push(DnsQuestion::new("spoof.test".to_string(), QueryType::A));
                spoof.answers.push(ResourceRecord {
                    name: "spoof.test".to_string(),
                    class: 1,
                    ttl: 300,
                    data: RData::A(Ipv4Addr::new(6, 6, 6, 6)),
                });
                let mut spoof_pb = PacketBuffer::new();
                if spoof.write(&mut spoof_pb).is_ok() {
                    let _ = attacker_socket
                        .send_to(spoof_pb.get_buffer_to_pos(), src)
                        .await;
                }

                tokio::time::sleep(Duration::from_millis(15)).await;

                // Legitimate resolver responds afterward
                let mut real = DnsPacket::new();
                real.header.id = id;
                real.header.response = true;
                real.header.rescode = ResultCode::NOERROR;
                real.questions
                    .push(DnsQuestion::new("spoof.test".to_string(), QueryType::A));
                real.answers.push(ResourceRecord {
                    name: "spoof.test".to_string(),
                    class: 1,
                    ttl: 300,
                    data: RData::A(Ipv4Addr::new(1, 2, 3, 4)),
                });
                let mut real_pb = PacketBuffer::new();
                if real.write(&mut real_pb).is_ok() {
                    let _ = legit_socket.send_to(real_pb.get_buffer_to_pos(), src).await;
                }
            }
        });

        let resolver = AsyncResolver::new(Some(1)).await.unwrap();
        let res = resolver
            .resolve_with_timeout(
                legit_addr,
                "spoof.test",
                &QueryType::A,
                &TransportProtocol::UDP,
                true,
                Duration::from_millis(500),
            )
            .await;

        server_task.abort();
        let packet = res.expect("Legitimate response should succeed despite prior spoofed packet");
        assert_eq!(packet.answers[0].data, RData::A(Ipv4Addr::new(1, 2, 3, 4)));
    }

    #[tokio::test]
    async fn test_udp_rejects_qr_zero_and_question_mismatch() {
        let mock_socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let mock_addr = mock_socket.local_addr().unwrap();

        let server_socket = Arc::clone(&mock_socket);
        let server_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            for attempt in 0..3 {
                let Ok((len, src)) = server_socket.recv_from(&mut buf).await else {
                    break;
                };
                if len < 12 {
                    continue;
                }
                let id = u16::from_be_bytes([buf[0], buf[1]]);
                let mut bad = DnsPacket::new();
                bad.header.id = id;
                if attempt == 0 {
                    // Send reflected QR=0 packet first; dispatcher must ignore it and accept the real reply.
                    bad.header.response = false;
                    bad.questions
                        .push(DnsQuestion::new("check.test".to_string(), QueryType::A));
                    let mut bad_pb = PacketBuffer::new();
                    if bad.write(&mut bad_pb).is_ok() {
                        let _ = server_socket.send_to(bad_pb.get_buffer_to_pos(), src).await;
                    }
                    let mut ok = DnsPacket::new();
                    ok.header.id = id;
                    ok.header.response = true;
                    ok.header.rescode = ResultCode::NOERROR;
                    ok.questions
                        .push(DnsQuestion::new("check.test".to_string(), QueryType::A));
                    ok.answers.push(ResourceRecord {
                        name: "check.test".to_string(),
                        class: 1,
                        ttl: 60,
                        data: RData::A(Ipv4Addr::new(1, 2, 3, 4)),
                    });
                    let mut ok_pb = PacketBuffer::new();
                    if ok.write(&mut ok_pb).is_ok() {
                        let _ = server_socket.send_to(ok_pb.get_buffer_to_pos(), src).await;
                    }
                } else {
                    bad.header.response = true;
                    bad.header.rescode = if attempt == 1 {
                        ResultCode::NOERROR
                    } else {
                        ResultCode::NXDOMAIN
                    };
                    bad.questions
                        .push(DnsQuestion::new("wrong.test".to_string(), QueryType::A));
                    let mut pb = PacketBuffer::new();
                    if bad.write(&mut pb).is_ok() {
                        let _ = server_socket.send_to(pb.get_buffer_to_pos(), src).await;
                    }
                }
            }
        });

        // Direct validation must also reject QR=0.
        let mut qr_zero = DnsPacket::new();
        qr_zero.header.id = 7;
        assert!(matches!(
            AsyncResolver::validate_response(&qr_zero, 7, "check.test", QueryType::A),
            Err(DnsError::ProtocolData(_))
        ));

        let resolver = AsyncResolver::new(Some(1)).await.unwrap();
        let valid_after_qr_zero = resolver
            .resolve_with_timeout(
                mock_addr,
                "check.test",
                &QueryType::A,
                &TransportProtocol::UDP,
                true,
                Duration::from_millis(500),
            )
            .await;
        assert!(valid_after_qr_zero.is_ok());

        for _ in 0..2 {
            let mismatch_res = resolver
                .resolve_with_timeout(
                    mock_addr,
                    "check.test",
                    &QueryType::A,
                    &TransportProtocol::UDP,
                    true,
                    Duration::from_millis(500),
                )
                .await;
            assert!(matches!(mismatch_res, Err(DnsError::ProtocolData(_))));
        }

        server_task.abort();
    }

    async fn handle_mock_tcp_client(mut stream: TcpStream) {
        loop {
            let mut len_buf = [0u8; 2];
            if stream.read_exact(&mut len_buf).await.is_err() {
                break;
            }
            let msg_len = usize::from(u16::from_be_bytes(len_buf));
            let mut req_buf = vec![0u8; msg_len];
            if stream.read_exact(&mut req_buf).await.is_err() {
                break;
            }
            let Ok(req) = parse_dns_packet(&req_buf) else {
                break;
            };
            let qname = req
                .questions
                .first()
                .map_or_else(String::new, |q| q.name.clone());

            let mut response = DnsPacket::new();
            response.header.id = req.header.id;
            response.header.response = true;
            response
                .questions
                .push(DnsQuestion::new(qname.clone(), QueryType::A));
            if qname.eq_ignore_ascii_case("missing.test") {
                response.header.rescode = ResultCode::NXDOMAIN;
            } else {
                response.header.rescode = ResultCode::NOERROR;
                response.answers.push(ResourceRecord {
                    name: qname,
                    class: 1,
                    ttl: 300,
                    data: RData::A(Ipv4Addr::new(5, 6, 7, 8)),
                });
            }

            let mut pb = PacketBuffer::new();
            if response.write(&mut pb).is_err() {
                break;
            }
            let body = pb.get_buffer_to_pos();
            let resp_len = u16::try_from(body.len()).unwrap();
            if stream.write_all(&resp_len.to_be_bytes()).await.is_err()
                || stream.write_all(body).await.is_err()
            {
                break;
            }
        }
    }

    #[tokio::test]
    async fn test_tcp_reuses_connection_across_nxdomain_and_concurrent_connect() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accept_count = Arc::new(atomic::AtomicUsize::new(0));
        let accept_count_srv = Arc::clone(&accept_count);

        let server_task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                accept_count_srv.fetch_add(1, Ordering::Relaxed);
                tokio::spawn(handle_mock_tcp_client(stream));
            }
        });

        let resolver = AsyncResolver::new(Some(1)).await.unwrap();

        let first = resolver
            .resolve_with_timeout(
                addr,
                "missing.test",
                &QueryType::A,
                &TransportProtocol::TCP,
                true,
                Duration::from_millis(500),
            )
            .await;
        assert!(matches!(first, Err(DnsError::NonExistentDomain)));

        let second = resolver
            .resolve_with_timeout(
                addr,
                "valid.test",
                &QueryType::A,
                &TransportProtocol::TCP,
                true,
                Duration::from_millis(500),
            )
            .await;
        assert!(second.is_ok(), "Second TCP query failed: {second:?}");

        // Concurrent follow-ups should also reuse the exact same single-flight TCP connection
        let (r1, r2) = tokio::join!(
            resolver.resolve_with_timeout(
                addr,
                "valid.test",
                &QueryType::A,
                &TransportProtocol::TCP,
                true,
                Duration::from_millis(500),
            ),
            resolver.resolve_with_timeout(
                addr,
                "missing.test",
                &QueryType::A,
                &TransportProtocol::TCP,
                true,
                Duration::from_millis(500),
            ),
        );
        assert!(r1.is_ok());
        assert!(matches!(r2, Err(DnsError::NonExistentDomain)));

        server_task.abort();
        assert!(accept_count.load(Ordering::Relaxed) <= 2);
    }

    async fn handle_single_query_tcp_client(mut stream: TcpStream, close_delay: Option<Duration>) {
        let mut len_buf = [0u8; 2];
        if stream.read_exact(&mut len_buf).await.is_err() {
            return;
        }
        let msg_len = usize::from(u16::from_be_bytes(len_buf));
        let mut req_buf = vec![0u8; msg_len];
        if stream.read_exact(&mut req_buf).await.is_err() {
            return;
        }
        let Ok(req) = parse_dns_packet(&req_buf) else {
            return;
        };
        let qname = req
            .questions
            .first()
            .map_or_else(String::new, |q| q.name.clone());

        let mut response = DnsPacket::new();
        response.header.id = req.header.id;
        response.header.response = true;
        response
            .questions
            .push(DnsQuestion::new(qname.clone(), QueryType::A));
        if qname.eq_ignore_ascii_case("missing.test") {
            response.header.rescode = ResultCode::NXDOMAIN;
        } else {
            response.header.rescode = ResultCode::NOERROR;
            response.answers.push(ResourceRecord {
                name: qname,
                class: 1,
                ttl: 300,
                data: RData::A(Ipv4Addr::new(5, 6, 7, 8)),
            });
        }

        let mut pb = PacketBuffer::new();
        if response.write(&mut pb).is_err() {
            return;
        }
        let body = pb.get_buffer_to_pos();
        let resp_len = u16::try_from(body.len()).unwrap();
        let _ = stream.write_all(&resp_len.to_be_bytes()).await;
        let _ = stream.write_all(body).await;
        let _ = stream.flush().await;
        if let Some(delay) = close_delay {
            tokio::time::sleep(delay).await;
        }
    }

    #[tokio::test]
    async fn test_tcp_reconnects_when_server_closes_after_every_query() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            let mut idx = 0usize;
            while let Ok((stream, _)) = listener.accept().await {
                let delay = (idx % 2 == 1).then_some(Duration::from_millis(5));
                idx += 1;
                tokio::spawn(handle_single_query_tcp_client(stream, delay));
            }
        });

        let resolver = AsyncResolver::new(Some(1)).await.unwrap();
        for i in 0..16 {
            let domain = if i % 2 == 0 {
                "valid.test"
            } else {
                "missing.test"
            };
            let res = resolver
                .resolve_with_timeout(
                    addr,
                    domain,
                    &QueryType::A,
                    &TransportProtocol::TCP,
                    true,
                    Duration::from_millis(500),
                )
                .await;
            if i % 2 == 0 {
                assert!(res.is_ok(), "Query {i} failed: {res:?}");
            } else {
                assert!(
                    matches!(res, Err(DnsError::NonExistentDomain)),
                    "Query {i} unexpected error: {res:?}"
                );
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        server_task.abort();
    }

    #[tokio::test]
    async fn test_tcp_pool_bounds_concurrent_connections() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let active = Arc::new(atomic::AtomicUsize::new(0));
        let peak = Arc::new(atomic::AtomicUsize::new(0));
        let active_srv = Arc::clone(&active);
        let peak_srv = Arc::clone(&peak);

        let server_task = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let cur = active_srv.fetch_add(1, Ordering::SeqCst) + 1;
                peak_srv.fetch_max(cur, Ordering::SeqCst);
                let active_conn = Arc::clone(&active_srv);
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    let mut len_buf = [0u8; 2];
                    while stream.read_exact(&mut len_buf).await.is_ok() {
                        let msg_len = usize::from(u16::from_be_bytes(len_buf));
                        let mut req_buf = vec![0u8; msg_len];
                        if stream.read_exact(&mut req_buf).await.is_err() {
                            break;
                        }
                        let Ok(req) = parse_dns_packet(&req_buf) else {
                            break;
                        };
                        let qname = req
                            .questions
                            .first()
                            .map_or_else(String::new, |q| q.name.clone());
                        let mut response = DnsPacket::new();
                        response.header.id = req.header.id;
                        response.header.response = true;
                        response.header.rescode = ResultCode::NOERROR;
                        response
                            .questions
                            .push(DnsQuestion::new(qname.clone(), QueryType::A));
                        response.answers.push(ResourceRecord {
                            name: qname,
                            class: 1,
                            ttl: 300,
                            data: RData::A(Ipv4Addr::new(5, 6, 7, 8)),
                        });
                        let mut pb = PacketBuffer::new();
                        if response.write(&mut pb).is_err() {
                            break;
                        }
                        let body = pb.get_buffer_to_pos();
                        let resp_len = u16::try_from(body.len()).unwrap();
                        if stream.write_all(&resp_len.to_be_bytes()).await.is_err()
                            || stream.write_all(body).await.is_err()
                        {
                            break;
                        }
                    }
                    active_conn.fetch_sub(1, Ordering::SeqCst);
                });
            }
        });

        let resolver = AsyncResolver::new(Some(1)).await.unwrap();
        let mut handles = Vec::with_capacity(12);
        for _ in 0..12 {
            let res_clone = resolver.clone();
            handles.push(tokio::spawn(async move {
                res_clone
                    .resolve_with_timeout(
                        addr,
                        "pooled.test",
                        &QueryType::A,
                        &TransportProtocol::TCP,
                        true,
                        Duration::from_millis(500),
                    )
                    .await
            }));
        }

        for handle in handles {
            assert!(handle.await.unwrap().is_ok());
        }

        server_task.abort();
        assert!(peak.load(Ordering::SeqCst) <= MAX_TCP_CONNECTIONS_PER_RESOLVER);
    }

    #[test]
    fn test_pending_query_guard_aba_does_not_evict_reused_id() {
        let pending: PendingQueryMap = DashMap::new();
        let addr: SocketAddr = "127.0.0.1:53".parse().unwrap();
        let (tx1, _rx1) = oneshot::channel();
        pending.insert(
            42,
            PendingQueryEntry {
                expected_addr: addr,
                token: 1,
                sender: tx1,
            },
        );
        let guard1 = PendingQueryGuard::new(42, 1, &pending);

        // Simulate dispatch removing slot 42 before guard1 drops, then a new task reusing ID 42.
        let _ = pending.remove(&42);
        let (tx2, _rx2) = oneshot::channel();
        pending.insert(
            42,
            PendingQueryEntry {
                expected_addr: addr,
                token: 2,
                sender: tx2,
            },
        );

        drop(guard1);
        let retained = pending.get(&42).expect("token 2 must remain intact");
        assert_eq!(retained.token, 2);
    }

    async fn bind_dual_transport_mock() -> (tokio::net::TcpListener, UdpSocket, SocketAddr) {
        for _ in 0..10 {
            let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = tcp.local_addr().unwrap();
            if let Ok(udp) = UdpSocket::bind(addr).await {
                return (tcp, udp, addr);
            }
        }
        panic!("Failed to bind UDP+TCP on same ephemeral loopback port");
    }

    #[tokio::test]
    async fn test_udp_truncation_falls_back_to_tcp() {
        let (tcp_listener, udp_socket, addr) = bind_dual_transport_mock().await;

        let udp_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            if let Ok((len, src)) = udp_socket.recv_from(&mut buf).await
                && len >= 12
            {
                let mut tc_resp = DnsPacket::new();
                tc_resp.header.id = u16::from_be_bytes([buf[0], buf[1]]);
                tc_resp.header.response = true;
                tc_resp.header.truncated_message = true;
                tc_resp.header.rescode = ResultCode::NOERROR;
                tc_resp
                    .questions
                    .push(DnsQuestion::new("trunc.test".to_string(), QueryType::A));
                let mut pb = PacketBuffer::new();
                if tc_resp.write(&mut pb).is_ok() {
                    let _ = udp_socket.send_to(pb.get_buffer_to_pos(), src).await;
                }
            }
        });

        let tcp_task = tokio::spawn(async move {
            if let Ok((stream, _)) = tcp_listener.accept().await {
                handle_single_query_tcp_client(stream, None).await;
            }
        });

        let resolver = AsyncResolver::new(Some(1)).await.unwrap();
        let res = resolver
            .resolve_with_timeout(
                addr,
                "trunc.test",
                &QueryType::A,
                &TransportProtocol::UDP,
                true,
                Duration::from_millis(500),
            )
            .await;

        udp_task.abort();
        tcp_task.abort();

        let packet = res.expect("TC=1 UDP reply should fall back to TCP");
        assert_eq!(packet.answers.len(), 1);
        assert_eq!(packet.answers[0].data, RData::A(Ipv4Addr::new(5, 6, 7, 8)));
    }

    #[tokio::test]
    async fn test_tcp_deadline_bounds_semaphore_wait() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let held = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let held_srv = Arc::clone(&held);

        let server_task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                held_srv.lock().await.push(stream);
            }
        });

        let resolver = AsyncResolver::new(Some(1)).await.unwrap();
        let start = std::time::Instant::now();
        let mut handles = Vec::new();
        for _ in 0..(MAX_TCP_CONNECTIONS_PER_RESOLVER + 2) {
            let res_clone = resolver.clone();
            handles.push(tokio::spawn(async move {
                res_clone
                    .resolve_with_timeout(
                        addr,
                        "blackhole.test",
                        &QueryType::A,
                        &TransportProtocol::TCP,
                        true,
                        Duration::from_millis(120),
                    )
                    .await
            }));
        }

        for h in handles {
            let out = h.await.unwrap();
            assert!(matches!(out, Err(DnsError::Timeout(_))));
        }

        let elapsed = start.elapsed();
        server_task.abort();
        assert!(elapsed < Duration::from_millis(500));
    }

    #[tokio::test]
    async fn test_shutdown_unblocks_inflight_udp_immediately() {
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = silent.local_addr().unwrap();
        let resolver = AsyncResolver::new(Some(1)).await.unwrap();

        let res_clone = resolver.clone();
        let query_handle = tokio::spawn(async move {
            res_clone
                .resolve_with_timeout(
                    addr,
                    "shutdown.test",
                    &QueryType::A,
                    &TransportProtocol::UDP,
                    true,
                    Duration::from_secs(5),
                )
                .await
        });

        tokio::time::sleep(Duration::from_millis(20)).await;
        let start = std::time::Instant::now();
        resolver.shutdown();
        let result = query_handle.await.unwrap();

        assert!(result.is_err());
        assert!(start.elapsed() < Duration::from_millis(250));
    }

    #[tokio::test]
    async fn test_dead_udp_entry_is_skipped_and_shutdown_closes_tcp_waiters_and_overflow_safe() {
        // 1. Timeout overflow returns InvalidData instead of panicking.
        let resolver = AsyncResolver::new(Some(2)).await.unwrap();
        let dummy: SocketAddr = "127.0.0.1:53".parse().unwrap();
        let overflow = resolver
            .resolve_with_timeout(
                dummy,
                "overflow.test",
                &QueryType::A,
                &TransportProtocol::UDP,
                true,
                Duration::MAX,
            )
            .await;
        assert!(matches!(overflow, Err(DnsError::InvalidData(_))));

        // 2. Marking one UDP socket dead skips it; marking all dead fails fast.
        resolver.inner.udp_entries[0]
            .alive
            .store(false, Ordering::Release);
        assert!(resolver.select_live_udp_entry().is_ok());
        resolver.inner.udp_entries[1]
            .alive
            .store(false, Ordering::Release);
        assert!(matches!(
            resolver.select_live_udp_entry(),
            Err(DnsError::Internal(_))
        ));

        // 3. shutdown() closes saturated TCP endpoint pool semaphores immediately.
        let tcp_resolver = AsyncResolver::new(Some(1)).await.unwrap();
        let pool = Arc::new(TcpEndpointPool::new());
        let _permits = pool
            .semaphore
            .acquire_many(u32::try_from(MAX_TCP_CONNECTIONS_PER_RESOLVER).unwrap())
            .await
            .unwrap();
        tcp_resolver
            .inner
            .tcp_pools
            .insert(dummy, Arc::clone(&pool));

        let clone = tcp_resolver.clone();
        let waiter = tokio::spawn(async move {
            clone
                .resolve_with_timeout(
                    dummy,
                    "closed.test",
                    &QueryType::A,
                    &TransportProtocol::TCP,
                    true,
                    Duration::from_secs(5),
                )
                .await
        });

        tokio::time::sleep(Duration::from_millis(20)).await;
        let start = std::time::Instant::now();
        tcp_resolver.shutdown();
        let res = waiter.await.unwrap();
        assert!(matches!(res, Err(DnsError::Internal(_))));
        assert!(start.elapsed() < Duration::from_millis(250));
    }
}
