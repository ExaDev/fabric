//! What the owners of machines signed decides where a workload runs (Architecture Section 6.6), from the enrolment of a machine to the choice of a host.
//!
//! The control quorum records what an owner signed, the record goes to disk and back as in a restart, and the scheduler follows what was read.

mod cross_silicon;
mod group_caps;
mod ownership;
mod support;
