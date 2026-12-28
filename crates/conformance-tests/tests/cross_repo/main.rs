//! The pinned libraries with each other. Every test gives what one library made to another one, through their public interfaces alone, so it fails when two pins no longer agree.

#[cfg(unix)]
mod gpu;
mod memoize;
#[cfg(unix)]
mod network;
#[cfg(unix)]
mod pressure;
mod storage;
mod streams;
mod support;
