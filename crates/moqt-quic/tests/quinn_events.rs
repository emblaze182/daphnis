//! The event queue of our quinn copy, which an endpoint uses to pass
//! events to each connection. Its tests are in the module itself; they
//! run here, as the copy's own tests are not built with the workspace.

#[path = "../../../vendor/quinn/src/events.rs"]
mod events;
