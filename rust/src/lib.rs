//! Rust implementation of the Humbra Cast sender.
//!
//! The crate discovers Cast receivers, authenticates the receiver through the
//! Open Screen device-auth challenge bound to the live TLS certificate, and
//! controls playback over a single bounded worker. Its fixtures and acceptance
//! criteria are shared with the native Blood implementation in this repository.
//!
//! Discovery does not establish identity. A session refuses to send application
//! or media commands until the device proof verifies.

pub mod cast;

pub use cast::{Device, MediaStreamType, Session, discover, is_recoverable};
