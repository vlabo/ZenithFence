#![cfg_attr(not(test), no_std)]
extern crate alloc;

pub mod command;
pub mod info;

// Rust and Go agree on the wire format (with kext_interface/wire_test.go).
#[cfg(test)]
mod wire_test;
