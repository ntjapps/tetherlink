//! tetherlink: host a Wi-Fi hotspot on Windows and share the PC's own
//! connection through a user-space network stack.
//!
//! Stages 1 and 2: the hotspot, DHCP, and the relay that gives its clients
//! internet access (packet capture, DNS, TCP/UDP/ICMP). The rest of the CLI
//! follows in later stages (see README).
//!
//! The crate is shared by the `tetherlink` command line and the
//! `tetherlink-gui` window; the modules a front end needs are public.

pub mod clients;
pub mod config;
pub mod controller;
mod dhcp;
mod divert;
mod dns;
mod driver;
mod egress;
mod forwarding;
mod hotspot;
pub mod icon;
pub mod instance;
pub mod logbuf;
mod mac;
pub mod mcp;
pub mod mobile_hotspot;
mod netif;
mod packet;
mod ping;
mod radio;
mod relay;
pub mod settings;
pub mod speed;
pub mod start;
pub mod status;
mod upstream;
pub mod version;
