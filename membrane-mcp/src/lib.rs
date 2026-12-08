//! OAuth-protected MCP adapter for a Membrane gate.
//!
//! The adapter is the OAuth boundary; the gate stays the authorization
//! boundary. ChatGPT (or any MCP client) connects only to this adapter. The
//! adapter validates the bearer token, maps the one approved OAuth subject to
//! the configured caller identity, signs each downstream call with that
//! caller's key, and forwards it to the gate's `/v1/tools/invoke`. The gate's
//! policy check still decides. A valid OAuth login alone authorizes nothing.

pub mod config;
pub mod gate;
pub mod mcp;
pub mod oauth;
pub mod server;
