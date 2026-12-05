//! The relay's side of the NAT probe ([`moqt_quic::probe`]): a pong for each
//! ping once its delay has passed, on the probe's own connection, and
//! nothing else. A probe is no session and no device here.

use crate::{add, Hub};
use moqt_quic::probe::{decode, encode, BROKEN, REFUSED};
use std::cell::Cell;
use std::rc::Rc;
use tokio::task::spawn_local;

/// A probe held, counted while it lasts.
struct Held(Rc<Hub>);

impl Drop for Held {
    fn drop(&mut self) {
        self.0.probes.set(self.0.probes.get() - 1);
    }
}

/// Serves one probe's connection until it ends. Where the relay checks
/// certificates, only a device's is taken; past `Limits::probes_max`
/// probes held, one more is refused.
pub(crate) async fn serve(hub: Rc<Hub>, connection: quinn::Connection) {
    let device = !hub.checking
        || matches!(
            device_auth::peer_identity(&connection),
            Some(device_auth::Identity::Device(_))
        );
    if !device || hub.probes.get() >= hub.limits.probes_max {
        add(&hub.probes_refused, 1);
        connection.close(REFUSED.into(), b"refused");
        return;
    }
    add(&hub.probes, 1);
    let _held = Held(hub.clone());
    let pending = Rc::new(Cell::new(0u32));
    let broken = |why: &str| connection.close(BROKEN.into(), why.as_bytes());
    loop {
        let datagram = tokio::select! {
            datagram = connection.read_datagram() => match datagram {
                Ok(datagram) => datagram,
                Err(_) => return,
            },
            _ = connection.accept_uni() => return broken("only pings"),
            _ = connection.accept_bi() => return broken("only pings"),
        };
        let Some((sequence, delay)) = decode(&datagram) else {
            return broken("no ping");
        };
        if delay > hub.limits.probe_delay_max {
            return broken("delay too long");
        }
        if pending.get() >= hub.limits.probe_pending_max {
            return broken("too many pongs pending");
        }
        pending.set(pending.get() + 1);
        let (hub, connection, pending) = (hub.clone(), connection.clone(), pending.clone());
        spawn_local(async move {
            tokio::time::sleep(delay).await;
            pending.set(pending.get() - 1);
            // To the address the connection uses now: after a ping from a
            // new one, QUIC has checked it.
            if connection
                .send_datagram(encode(sequence, delay).into())
                .is_ok()
            {
                add(&hub.pongs, 1);
            }
        });
    }
}
