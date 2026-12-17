//! dcb: a scalable, configurable backend compatible with Discord clients.

// Query results are read straight into tuples matching their SELECT lists;
// naming each one would add more noise than it removes.
#![allow(clippy::type_complexity)]

pub mod api;
pub mod auth;
pub mod bus;
pub mod cdn;
pub mod client_ip;
pub mod config;
pub mod db;
pub mod e2ee;
pub mod error;
pub mod gateway;
pub mod health;
pub mod models;
pub mod permissions;
pub mod qbool;
pub mod s3;
pub mod ratelimit;
pub mod sms;
pub mod snowflake;
pub mod single_port;
pub mod mail;
pub mod mfa;
pub mod state;
pub mod storage;
pub mod unfurl;
pub mod store;
pub mod views;
pub mod voice;
#[cfg(test)]
mod fuzz_tests;
