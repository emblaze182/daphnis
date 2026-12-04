//! A relay renews its own certificate over MoQT: after a third of its certificate's life, it makes a new key,
//! asks for a certificate for it on `.relay/<role>/<name>/cert-request`
//! and waits on `.relay/<role>/<name>/cert`, over a session of its own to
//! its relay above, or to itself if it is a core relay: the issuer service
//! watches `.relay` at every core relay. It shows its current certificate,
//! and the relay it asks holds that session to its path. The new
//! certificate is written to the relay's files, the key first, and swapped
//! in at once (`moqt_quic::Credentials`); the sessions on the old one are
//! wound down over the time it has left. A failed try is tried again after
//! `retry`, at random within it. A new relay first enrolls with a code:
//! [`enroll`]. The code is shared with every other server, in
//! `moqt_location::renewal`.

pub use moqt_location::renewal::{enroll, keep_renewed, renew_once, write_files, AskAt, Renewal};
