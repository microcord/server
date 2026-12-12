//! dcb: a scalable, configurable backend compatible with Discord clients.

pub mod api;
pub mod auth;
pub mod bus;
pub mod cdn;
pub mod client_ip;
pub mod config;
pub mod db;
pub mod error;
pub mod gateway;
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
