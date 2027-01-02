//! Who may run a session that is kept in lockstep with a shadow (`ha_mode = shadow_live`), and who runs a persistent VM whose host sleeps, as a daemon decides it for the hosts that ask over the wire.
//!
//! The daemon is a voter here, and the primary and the shadow are clients with keys of their own. So the tests hold what a node of another version relies on, and not what the code of this one calls. What a primary does once it has lost its lease needs a microVM, and is in `live_peers`.
#![cfg(unix)]

mod admission;
mod decoupling;
mod sleeping;
mod voting;
mod wire;
