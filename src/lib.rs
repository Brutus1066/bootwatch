//! BootWatch: what starts automatically on this computer, and what is new since last time.
//! Read-only: it reads the registry, task definitions and files, and never runs, changes or
//! deletes anything.

pub mod assess;
pub mod cmdline;
pub mod content;
pub mod demo;
pub mod dpkg;
pub mod fileinfo;
pub mod model;
pub mod platform;
pub mod report;
pub mod store;
pub mod unix;
#[cfg(windows)]
pub mod win;
pub mod wmi;
