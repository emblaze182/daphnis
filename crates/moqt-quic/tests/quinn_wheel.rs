//! The timer wheel of our quinn copy, which holds the timers of all of an
//! endpoint's connections. Its tests are in the module itself; they run
//! here, as the copy's own tests are not built with the workspace.

#[path = "../../../vendor/quinn/src/wheel.rs"]
mod wheel;
