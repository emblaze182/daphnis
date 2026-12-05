//! Several links upward: what a link is, the rules for
//! hopping between links, and how a link's health is judged from what
//! QUIC already reports.
//!
//! A link is a pair: the local address the relay sends from (the endpoint
//! bound to it) and the relay above. One link is active and carries
//! everything; the others are open as standby, so a hop or a failover
//! needs no handshake. Every `sample` the relay reads each link's QUIC
//! figures: the round-trip time against its minimum, the packets lost
//! among those sent, the congestion events, and whether anything came
//! back. A link degrades when its round-trip time rises well above its
//! minimum, or it loses packets, or it meets congestion, or it has heard
//! nothing back for too long; once the active link has degraded for
//! `degraded_for` samples in a row, the relay hops to a standby that looks
//! promising, if there is one: healthy itself, and not slower than the
//! active link by more than `promising`. No hop happens while the active
//! link does the job, however good another looks. A link left behind is
//! not taken again for `hold_down`, so calls never flip back and forth.
//! A mobile relay keeps no standby while idle (`on_demand`): it opens one
//! when calls run over the active link or the link starts to degrade, so
//! a hop or failover then takes one round trip, and closes it again once
//! both have ended for a while.
//! The defaults are provisional until measured on real links.

use std::net::SocketAddr;
use std::time::Duration;

/// One link upward.
#[derive(Clone)]
pub struct Link {
    /// The link's name, for reports.
    pub name: String,
    /// The endpoint, bound to the local address this link is sent from.
    pub endpoint: quinn::Endpoint,
    /// Should keep the link alive often enough for a fresh round-trip
    /// time on a standby link (about a second).
    pub config: quinn::ClientConfig,
    /// For a mobile relay (`HopRules::on_demand`), where the line pays for
    /// every packet: how to open the link while no standby is wanted, so
    /// that it carries alone and keeps alive seldom. A standby opened for
    /// a call or a degrading link takes `config`. `None` opens every link
    /// with `config`.
    pub quiet: Option<quinn::ClientConfig>,
    /// The relay above.
    pub address: SocketAddr,
    /// The name in the certificate of the relay above.
    pub server_name: String,
}

/// When a link counts as degraded, and when the relay hops.
#[derive(Debug, Clone, PartialEq)]
pub struct HopRules {
    /// How often each link's figures are read.
    pub sample: Duration,
    /// The round-trip time counts as risen when it is more than this many
    /// times its minimum...
    pub rtt_factor: f64,
    /// ...and more than this above it.
    pub rtt_margin: Duration,
    /// The share of packets lost in one sample that counts as degrading,
    pub loss: f64,
    /// judged only once a sample saw this many packets sent.
    pub loss_floor: u64,
    /// Congestion events in one sample that count as degrading.
    pub congestion: u64,
    /// A link that sent and has heard nothing back for this long, or four
    /// round-trip times if longer, is silent: a path gone dark, which QUIC
    /// shows as loss only late, and as no new round-trip time at all.
    pub silence: Duration,
    /// Samples in a row the active link must have degraded before a hop.
    pub degraded_for: u32,
    /// A standby looks promising when it is healthy and its round-trip
    /// time is at most this many times the active link's.
    pub promising: f64,
    /// A link left behind is not hopped to again for this long.
    pub hold_down: Duration,
    /// After the switch, how long objects still on their way over the old
    /// link are taken, before it is closed.
    pub drain: Duration,
    /// The longest the old link stays open after a hop while the relay
    /// above moves what it gets from us; a different relay above never
    /// does, as only the same relay knows two links as ours.
    pub settle: Duration,
    /// A link that is down is opened again after a random time up to this,
    /// doubling up to `retry_max`.
    pub retry: Duration,
    /// The longest wait between tries. A relay's link upward is
    /// its only way out, and a try while the relay above is down fails at
    /// once and costs little, so the wait stays short: a relay above that
    /// restarts is linked again within this of being back. Waits are
    /// random, so the relays below do not all come at once.
    pub retry_max: Duration,
    /// For a mobile relay, where a second line costs: no standby
    /// while idle. A standby is opened the moment calls run over the
    /// active link or it starts to degrade, and closed once neither has
    /// been so for this long. Without it, as on fixed lines, the standby
    /// stays open.
    pub on_demand: Option<Duration>,
    /// How long the path up may be broken, counted from the break, before
    /// the relay tells the relays and devices below that it is cut off,
    /// if it found no other route meanwhile. A relay told so by
    /// the relay above counts from the break above, as the message says.
    pub cut_off_after: Duration,
    /// How long the path must be good again before the relay says it is
    /// connected again; what it says changes at most once in this time,
    /// so a path that flips is not told each time.
    pub steady_for: Duration,
}

impl Default for HopRules {
    fn default() -> HopRules {
        HopRules {
            sample: Duration::from_millis(250),
            rtt_factor: 2.0,
            rtt_margin: Duration::from_millis(20),
            loss: 0.05,
            loss_floor: 20,
            congestion: 2,
            silence: Duration::from_secs(1),
            degraded_for: 3,
            promising: 1.2,
            hold_down: Duration::from_secs(30),
            drain: Duration::from_millis(200),
            settle: Duration::from_secs(2),
            retry: Duration::from_secs(1),
            retry_max: Duration::from_secs(2),
            on_demand: None,
            cut_off_after: Duration::from_secs(5),
            steady_for: Duration::from_secs(10),
        }
    }
}

/// One reading of a link's QUIC figures.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Sample {
    pub rtt: Duration,
    pub min_rtt: Duration,
    pub sent_packets: u64,
    pub lost_packets: u64,
    pub congestion_events: u64,
    /// UDP datagrams sent and received on the link.
    pub datagrams_sent: u64,
    pub datagrams_received: u64,
}

impl Sample {
    pub fn of(connection: &quinn::Connection) -> Sample {
        let stats = connection.stats();
        let path = stats.path;
        Sample {
            rtt: path.rtt,
            min_rtt: path.min_rtt,
            sent_packets: path.sent_packets,
            lost_packets: path.lost_packets,
            congestion_events: path.congestion_events,
            datagrams_sent: stats.udp_tx.datagrams,
            datagrams_received: stats.udp_rx.datagrams,
        }
    }
}

/// A link's health, from one sample to the next.
#[derive(Debug, Clone, Default)]
pub(crate) struct Health {
    last: Option<Sample>,
    /// Samples in a row that found the link degrading.
    streak: u32,
    pub(crate) rtt: Duration,
    pub(crate) min_rtt: Duration,
    /// The share of packets lost in the last sample.
    pub(crate) loss: f64,
    /// Whether the last sample found the link degrading.
    pub(crate) degrading: bool,
    /// Whether the link sent and has heard nothing back for too long.
    pub(crate) silent: bool,
    /// How long the link has heard nothing, counted in samples.
    unheard: Duration,
    /// Whether it sent anything since it last heard something.
    asked: bool,
}

impl Health {
    /// Takes a new sample. Returns whether the link has now degraded for
    /// long enough to hop.
    pub(crate) fn judge(&mut self, sample: Sample, rules: &HopRules) -> bool {
        let (sent, lost, congestion, out, back) = match self.last {
            Some(last) => (
                sample.sent_packets.saturating_sub(last.sent_packets),
                sample.lost_packets.saturating_sub(last.lost_packets),
                sample
                    .congestion_events
                    .saturating_sub(last.congestion_events),
                sample.datagrams_sent.saturating_sub(last.datagrams_sent),
                sample
                    .datagrams_received
                    .saturating_sub(last.datagrams_received),
            ),
            None => (0, 0, 0, 0, 0),
        };
        let first = self.last.is_none();
        self.last = Some(sample);
        self.rtt = sample.rtt;
        self.min_rtt = sample.min_rtt;
        self.loss = if sent >= rules.loss_floor.max(1) {
            lost as f64 / sent as f64
        } else {
            0.0
        };
        let slow = sample.rtt > sample.min_rtt.mul_f64(rules.rtt_factor)
            && sample.rtt.saturating_sub(sample.min_rtt) > rules.rtt_margin;
        // A path that went dark shows no loss for a while: losses are
        // declared late, and the round-trip time is not measured at all.
        if back > 0 {
            self.unheard = Duration::ZERO;
            self.asked = false;
        } else if !first {
            self.unheard += rules.sample;
        }
        self.asked |= out > 0;
        self.silent = self.asked && self.unheard >= rules.silence.max(sample.rtt * 4);
        self.degrading =
            slow || self.silent || self.loss > rules.loss || congestion >= rules.congestion.max(1);
        self.streak = if self.degrading { self.streak + 1 } else { 0 };
        self.streak >= rules.degraded_for.max(1)
    }

    /// How long the link has heard nothing back.
    pub(crate) fn unheard(&self) -> Duration {
        self.unheard
    }

    /// Whether this standby looks promising in place of `active`.
    pub(crate) fn promising(&self, active: &Health, rules: &HopRules) -> bool {
        self.last.is_some()
            && !self.degrading
            && (active.silent || self.rtt <= active.rtt.mul_f64(rules.promising))
    }
}

/// One link as the relay sees it now.
#[derive(Debug, Clone, PartialEq)]
pub struct LinkStatus {
    pub name: String,
    /// Connected, as standby or active.
    pub up: bool,
    /// Carrying everything.
    pub active: bool,
    pub rtt: Duration,
    pub min_rtt: Duration,
    /// The share of packets lost in the last sample.
    pub loss: f64,
    /// Whether the last sample found it degrading.
    pub degrading: bool,
    /// UDP datagrams sent on the link's session so far.
    pub sent: u64,
}

impl HopRules {
    /// The wait before the next try to open a link that just failed:
    /// twice the last, up to `retry_max`, or `retry` if that is longer.
    pub fn retry_after(&self, window: Duration) -> Duration {
        (window * 2).min(self.retry_max.max(self.retry))
    }
}

/// A relay above, in [`choose`]: whether it carries everything now or
/// stands by now, and its round-trip time, if measured.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Above {
    pub active: bool,
    pub standby: bool,
    pub rtt: Option<Duration>,
}

/// Which relays above to hold, as places in the list given to [`choose`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Chosen {
    pub active: Option<usize>,
    pub standby: Option<usize>,
}

/// Which of `aboves` a relay below holds, for links taken from the
/// directors: one to carry everything and one to stand by. `aboves` are
/// the links held, then those of a race, in the order they completed.
///
/// With no active link, the first up carries everything and the next
/// stands by, as the race ran. Else the active one is kept unless another
/// has a round-trip time shorter by more than `better_by`, and so is the
/// standby: relays near each other in time are not swapped, and the link
/// a move leaves may stand by. One never measured is not taken.
pub fn choose(aboves: &[Above], better_by: Duration) -> Chosen {
    let measured = |at: usize| aboves[at].rtt.is_some();
    let rtt = |at: usize| aboves[at].rtt.unwrap_or(Duration::MAX);
    let best_but = |skip: &[usize]| {
        (0..aboves.len())
            .filter(|at| !skip.contains(at) && measured(*at))
            .min_by_key(|at| (rtt(*at), *at))
    };
    let shorter = |one: usize, than: usize| rtt(one).saturating_add(better_by) < rtt(than);
    let Some(held) = aboves.iter().position(|above| above.active) else {
        let mut up = (0..aboves.len()).filter(|at| measured(*at));
        return Chosen {
            active: up.next(),
            standby: up.next(),
        };
    };
    let active = match best_but(&[held]) {
        Some(best) if shorter(best, held) => best,
        _ => held,
    };
    let standing = aboves
        .iter()
        .enumerate()
        .position(|(at, above)| above.standby && at != active && measured(at));
    let standby = match standing {
        Some(standing) => match best_but(&[active, standing]) {
            Some(best) if shorter(best, standing) => Some(best),
            _ => Some(standing),
        },
        None => best_but(&[active]),
    };
    Chosen {
        active: Some(active),
        standby,
    }
}

#[cfg(test)]
mod tests {
    /// A relay's link upward is its only way out, and a try while
    /// the relay above is down fails at once; after many of them the wait
    /// must stay short, or the link stays down long after it is back.
    #[test]
    fn the_wait_between_tries_stays_short() {
        let rules = HopRules::default();
        let mut window = rules.retry;
        for _ in 0..20 {
            window = rules.retry_after(window);
            assert!(window <= Duration::from_secs(2), "{window:?}");
        }
        // A configured first wait longer than that is kept.
        let slow = HopRules {
            retry: Duration::from_secs(5),
            ..HopRules::default()
        };
        assert_eq!(slow.retry_after(slow.retry), Duration::from_secs(5));
    }

    use super::*;

    fn sample(rtt_ms: u64, min_ms: u64, sent: u64, lost: u64, congestion: u64) -> Sample {
        Sample {
            rtt: Duration::from_millis(rtt_ms),
            min_rtt: Duration::from_millis(min_ms),
            sent_packets: sent,
            lost_packets: lost,
            congestion_events: congestion,
            datagrams_sent: sent,
            datagrams_received: sent,
        }
    }

    #[test]
    fn a_link_degrades_only_after_samples_in_a_row() {
        let rules = HopRules::default();
        let mut health = Health::default();
        assert!(!health.judge(sample(20, 20, 100, 0, 0), &rules));
        // Round-trip time three times the minimum and 40 ms above it.
        assert!(!health.judge(sample(60, 20, 200, 0, 0), &rules));
        assert!(!health.judge(sample(60, 20, 300, 0, 0), &rules));
        // One good sample starts the count again.
        assert!(!health.judge(sample(21, 20, 400, 0, 0), &rules));
        assert!(!health.judge(sample(60, 20, 500, 0, 0), &rules));
        assert!(!health.judge(sample(60, 20, 600, 0, 0), &rules));
        assert!(health.judge(sample(60, 20, 700, 0, 0), &rules));
    }

    #[test]
    fn a_small_rise_on_a_short_path_is_no_degradation() {
        let rules = HopRules::default();
        let mut health = Health::default();
        // Three times the minimum, but only 2 ms above it.
        for sent in 1..10 {
            assert!(!health.judge(sample(3, 1, sent * 100, 0, 0), &rules));
        }
        assert!(!health.degrading);
    }

    #[test]
    fn loss_counts_once_enough_packets_were_sent() {
        let rules = HopRules::default();
        let mut health = Health::default();
        health.judge(sample(20, 20, 0, 0, 0), &rules);
        // 5 lost of 10: too few packets to judge.
        health.judge(sample(20, 20, 10, 5, 0), &rules);
        assert!(!health.degrading);
        // 10 lost of 100.
        health.judge(sample(20, 20, 110, 15, 0), &rules);
        assert!(health.degrading);
        assert!((health.loss - 0.1).abs() < 1e-9);
    }

    #[test]
    fn a_path_that_hears_nothing_back_degrades() {
        let rules = HopRules::default();
        let mut health = Health::default();
        let mut reading = sample(20, 20, 100, 0, 0);
        health.judge(reading, &rules);
        // Sent, nothing back: silent once a second has passed.
        reading.datagrams_sent += 5;
        health.judge(reading, &rules);
        assert!(!health.silent);
        for _ in 1..3 {
            health.judge(reading, &rules);
        }
        assert!(!health.silent, "750 ms");
        health.judge(reading, &rules);
        assert!(health.silent && health.degrading, "1 s");
        // Anything heard ends it.
        reading.datagrams_received += 1;
        health.judge(reading, &rules);
        assert!(!health.silent);
        // A long path is given four round trips.
        let mut far = Health::default();
        let mut reading = sample(400, 400, 100, 0, 0);
        far.judge(reading, &rules);
        reading.datagrams_sent += 1;
        for _ in 0..6 {
            far.judge(reading, &rules);
        }
        assert!(!far.silent, "1.5 s of 1.6 s");
        for _ in 0..2 {
            far.judge(reading, &rules);
        }
        assert!(far.silent);
        // A healthy standby is promising in place of a silent link,
        // however its round-trip time compares.
        let mut standby = Health::default();
        standby.judge(sample(1000, 1000, 10, 0, 0), &rules);
        assert!(standby.promising(&far, &rules));
    }

    #[test]
    fn congestion_events_count() {
        let rules = HopRules::default();
        let mut health = Health::default();
        health.judge(sample(20, 20, 100, 0, 0), &rules);
        health.judge(sample(20, 20, 200, 0, 1), &rules);
        assert!(!health.degrading);
        health.judge(sample(20, 20, 300, 0, 3), &rules);
        assert!(health.degrading);
    }

    fn up(rtt_ms: u64) -> Above {
        Above {
            active: false,
            standby: false,
            rtt: Some(Duration::from_millis(rtt_ms)),
        }
    }

    fn active(rtt_ms: u64) -> Above {
        Above {
            active: true,
            ..up(rtt_ms)
        }
    }

    fn standby(rtt_ms: u64) -> Above {
        Above {
            standby: true,
            ..up(rtt_ms)
        }
    }

    const BETTER_BY: Duration = Duration::from_millis(20);

    #[test]
    fn with_no_link_the_first_two_up_carry_and_stand_by() {
        // As they completed the race, not by their times.
        assert_eq!(
            choose(&[up(30), up(10), up(20)], BETTER_BY),
            Chosen {
                active: Some(0),
                standby: Some(1)
            }
        );
        assert_eq!(
            choose(&[up(30)], BETTER_BY),
            Chosen {
                active: Some(0),
                standby: None
            }
        );
        assert_eq!(choose(&[], BETTER_BY), Chosen::default());
    }

    #[test]
    fn the_active_link_is_left_only_for_one_shorter_by_the_margin() {
        // 15 ms shorter: kept.
        assert_eq!(choose(&[active(40), up(25)], BETTER_BY).active, Some(0));
        // 25 ms shorter: left, and it stands by now.
        assert_eq!(
            choose(&[active(40), up(15)], BETTER_BY),
            Chosen {
                active: Some(1),
                standby: Some(0)
            }
        );
    }

    #[test]
    fn the_standby_is_replaced_only_by_one_shorter_by_the_margin() {
        assert_eq!(
            choose(&[active(10), standby(50), up(35)], BETTER_BY).standby,
            Some(1)
        );
        assert_eq!(
            choose(&[active(10), standby(50), up(25)], BETTER_BY).standby,
            Some(2)
        );
        // With no standby, the shortest other stands by.
        assert_eq!(
            choose(&[active(10), up(50), up(35)], BETTER_BY).standby,
            Some(2)
        );
        // One never measured is no standby.
        let unknown = Above { rtt: None, ..up(0) };
        assert_eq!(choose(&[active(10), unknown], BETTER_BY).standby, None);
    }

    #[test]
    fn after_a_move_the_link_left_may_stand_by() {
        assert_eq!(
            choose(&[active(80), standby(120), up(10)], BETTER_BY),
            Chosen {
                active: Some(2),
                standby: Some(0)
            }
        );
    }

    #[test]
    fn a_standby_is_promising_only_when_healthy_and_not_much_slower() {
        let rules = HopRules::default();
        let mut active = Health::default();
        active.judge(sample(50, 20, 100, 0, 0), &rules);
        let mut standby = Health::default();
        assert!(!standby.promising(&active, &rules), "never sampled");
        standby.judge(sample(55, 50, 10, 0, 0), &rules);
        assert!(standby.promising(&active, &rules));
        standby.judge(sample(70, 50, 20, 0, 0), &rules);
        assert!(
            !standby.promising(&active, &rules),
            "slower by more than 1.2"
        );
        let mut sick = Health::default();
        sick.judge(sample(30, 30, 0, 0, 0), &rules);
        sick.judge(sample(30, 30, 100, 50, 0), &rules);
        assert!(!sick.promising(&active, &rules), "losing packets");
    }
}
