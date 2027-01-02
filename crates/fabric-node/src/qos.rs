//! Marks on the connections to peers, by which the kernel and the network tell lease renewals from bulk copies.

use std::io;

use fabric_traits::QosClass;
use tokio::net::TcpStream;

use crate::daemon::PeerFrameOp;

/// The class of a request to a peer, if it is one that others may have to wait behind.
pub(crate) const fn class_of(op: PeerFrameOp) -> Option<QosClass> {
    match op {
        PeerFrameOp::LeaseRenewal | PeerFrameOp::LeaseAsk => Some(QosClass::P0UrgentControl),
        PeerFrameOp::LiveMigRamPages
        | PeerFrameOp::RamByDigest
        | PeerFrameOp::LiveMigCutover
        | PeerFrameOp::ShadowEpochPush
        | PeerFrameOp::CoreVmmMigRamPages
        | PeerFrameOp::CoreVmmMigCutover
        | PeerFrameOp::CoreVmmShadowEpochPush
        | PeerFrameOp::ShadowWorkspace
        | PeerFrameOp::SwapHandover => Some(QosClass::P2ForegroundStream),
        PeerFrameOp::WalStoreBackground => Some(QosClass::P5BackgroundScrub),
        _ => None,
    }
}

/// The code point that a class has in the network: Class Selector 6 for control traffic and Assured Forwarding 11 for bulk data (RFC 4594), and Lower Effort for idle work (RFC 8622), in the upper six bits of the byte.
#[cfg(unix)]
const fn traffic_class(class: QosClass) -> u8 {
    match class {
        QosClass::P0UrgentControl => 48 << 2,
        QosClass::P1InteractiveRpc
        | QosClass::P2ForegroundStream
        | QosClass::P3Replication
        | QosClass::P4TelemetryBatch => 10 << 2,
        QosClass::P5BackgroundScrub => 1 << 2,
    }
}

/// The priority of a class in the queues of this host, as `linux/pkt_sched.h` names them: `TC_PRIO_INTERACTIVE`, `TC_PRIO_BULK` and `TC_PRIO_FILLER`.
#[cfg(target_os = "linux")]
const fn queue_priority(class: QosClass) -> u32 {
    match class {
        QosClass::P0UrgentControl => 6,
        QosClass::P1InteractiveRpc
        | QosClass::P2ForegroundStream
        | QosClass::P3Replication
        | QosClass::P4TelemetryBatch => 2,
        QosClass::P5BackgroundScrub => 1,
    }
}

/// Have the kernel and the network treat what goes over `stream` as `class`.
#[cfg(unix)]
pub(crate) fn mark(stream: &TcpStream, class: QosClass) -> io::Result<()> {
    if stream.peer_addr()?.is_ipv4() {
        rustix::net::sockopt::set_ip_tos(stream, traffic_class(class))?;
    } else {
        rustix::net::sockopt::set_ipv6_tclass(stream, traffic_class(class).into())?;
    }
    // Setting the traffic class of IPv4 also sets the priority, so this comes second.
    #[cfg(target_os = "linux")]
    socket2::SockRef::from(stream).set_priority(queue_priority(class))?;
    Ok(())
}

/// Windows ignores the traffic class that a program sets on a socket, and takes it from a policy of the administrator.
#[cfg(not(unix))]
pub(crate) fn mark(_stream: &TcpStream, _class: QosClass) -> io::Result<()> {
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use rustix::net::sockopt::{ip_tos, ipv6_tclass};
    use tokio::net::TcpListener;

    use super::*;

    #[tokio::test]
    async fn renewals_go_before_bulk_copies_and_those_before_idle_work() {
        for address in ["127.0.0.1:0", "[::1]:0"] {
            let listener = TcpListener::bind(address).await.unwrap();
            let server = listener.local_addr().unwrap();
            let expected = [
                (PeerFrameOp::LeaseRenewal, 48),
                (PeerFrameOp::ShadowEpochPush, 10),
                (PeerFrameOp::WalStoreBackground, 1),
            ];
            for (op, code_point) in expected {
                let stream = TcpStream::connect(server).await.unwrap();
                mark(&stream, class_of(op).unwrap()).unwrap();
                let byte = if server.is_ipv4() { u32::from(ip_tos(&stream).unwrap()) } else { ipv6_tclass(&stream).unwrap() };
                assert_eq!(byte >> 2, code_point, "{op:?} at {server}");
                #[cfg(target_os = "linux")]
                {
                    let priority = match op {
                        PeerFrameOp::LeaseRenewal => 6,
                        PeerFrameOp::ShadowEpochPush => 2,
                        _ => 1,
                    };
                    assert_eq!(socket2::SockRef::from(&stream).priority().unwrap(), priority, "{op:?} at {server}");
                }
            }
        }
    }
}
