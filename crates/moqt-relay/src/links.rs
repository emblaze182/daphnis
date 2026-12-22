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
//! link does the job, however good another looks.
//!
//! Nothing here flips calls back and forth. Silence alone is no reason to
//! hop: links of one site often cross one line, and fall silent and come
//! back together. A silent link is left only for one that goes on being
//! heard (`Health::outlives`). A link left behind is not taken again for
//! `hold_down`, unless the one taken instead fell silent. And a link that
//! works, but badly, is left once; if the next one is as bad, it is the
//! line, and each such hop waits twice as long as the one before (`Worn`).
//!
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
    /// A link left behind is not hopped to again for this long, unless from
    /// one that fell silent. Also the first wait between two hops away from
    /// links that work, but badly; each wait is twice the last, up to
    /// `worn_wait_max`.
    pub hold_down: Duration,
    /// The longest wait between two such hops.
    pub worn_wait_max: Duration,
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
            worn_wait_max: Duration::from_secs(300),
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
    /// UDP datagrams received on the link.
    pub datagrams_received: u64,
    /// Whether something sent on it waits to be acknowledged.
    pub awaits_answer: bool,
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
            datagrams_received: stats.udp_rx.datagrams,
            awaits_answer: connection.awaits_answer(),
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
    /// How long the link has heard nothing, counted in samples; and how
    /// long of that it waited for an answer. One that has nothing to say
    /// hears nothing either, and is not silent.
    unheard: Duration,
    unanswered: Duration,
    /// How long it has answered since it last took too long to, the same
    /// way.
    steady: Duration,
    /// Whether calls ran over it when it was last heard.
    called: bool,
}

impl Health {
    /// Takes a new sample. Returns whether the link has now degraded for
    /// long enough to hop.
    pub(crate) fn judge(&mut self, sample: Sample, rules: &HopRules) -> bool {
        let (sent, lost, congestion, back) = match self.last {
            Some(last) => (
                sample.sent_packets.saturating_sub(last.sent_packets),
                sample.lost_packets.saturating_sub(last.lost_packets),
                sample
                    .congestion_events
                    .saturating_sub(last.congestion_events),
                sample
                    .datagrams_received
                    .saturating_sub(last.datagrams_received),
            ),
            None => (0, 0, 0, 0),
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
        let heard = back > 0 || first;
        let waited = |so_far: Duration, waits: bool| match waits && !heard {
            true => so_far + rules.sample,
            false => Duration::ZERO,
        };
        self.unheard = waited(self.unheard, true);
        self.unanswered = waited(self.unanswered, sample.awaits_answer);
        // An answer takes a round trip, with a packet lost a few.
        let late = self.unanswered >= sample.rtt * 4 + rules.sample * 2;
        self.steady = match late {
            true => Duration::ZERO,
            false => self.steady + rules.sample,
        };
        let was_silent = self.silent;
        self.silent = late && self.unheard >= rules.silence.max(sample.rtt * 4);
        self.degrading =
            slow || self.silent || self.loss > rules.loss || congestion >= rules.congestion.max(1);
        // The losses a link shows when it is back are those of its silence.
        let just_back = was_silent && !self.silent;
        self.streak = match self.degrading && !just_back {
            true => self.streak + 1,
            false => 0,
        };
        self.streak >= rules.degraded_for.max(1)
    }

    /// Whether to ask the link if it is still there, told with each sample
    /// whether calls run over it: once, when one that carried voice goes
    /// quiet. One that only hears its voice has said nothing that waits for
    /// an answer, and would not be found silent.
    pub(crate) fn asks(&mut self, in_calls: bool, rules: &HopRules) -> bool {
        if self.unheard.is_zero() {
            self.called = in_calls;
        }
        self.unheard >= rules.sample * 2 && std::mem::take(&mut self.called)
    }

    /// Whether a silence ended so short a time ago that the round-trip time
    /// may still show it.
    pub(crate) fn just_back(&self) -> bool {
        self.last.is_some() && self.steady < Duration::from_secs(2)
    }

    /// Whether this link goes on while `active` is silent: heard from a
    /// `silence` after that one was last, and not just back itself. Where
    /// one line carries both, they fall silent together and are back
    /// together, one a little before the other.
    pub(crate) fn outlives(&self, active: &Health, rules: &HopRules) -> bool {
        self.unheard + rules.silence <= active.unheard && self.steady >= rules.silence * 3 / 2
    }

    /// How long the link has heard nothing back.
    pub(crate) fn unheard(&self) -> Duration {
        self.unheard
    }

    /// Whether this standby looks promising in place of `active`.
    pub(crate) fn promising(&self, active: &Health, rules: &HopRules) -> bool {
        self.last.is_some()
            && !self.degrading
            && match active.silent {
                true => self.outlives(active, rules),
                false => self.rtt <= active.rtt.mul_f64(rules.promising),
            }
    }
}

/// The hops away from links that work, but badly: the first is made at
/// once, and if the link hopped to turns out as bad, it is the line they
/// share, and each next one waits twice as long.
#[derive(Debug, Default)]
pub(crate) struct Worn {
    last: Option<tokio::time::Instant>,
    /// The wait after `last`.
    wait: Duration,
}

impl Worn {
    /// Whether such a hop may be made now; then it counts as made.
    pub(crate) fn may_hop(&mut self, now: tokio::time::Instant, rules: &HopRules) -> bool {
        let since = self.last.map(|last| now.duration_since(last));
        self.wait = match since {
            Some(since) if since < self.wait => return false,
            Some(since) if since < self.wait * 2 => (self.wait * 2).min(rules.worn_wait_max),
            // The first, or the line was good for long.
            _ => rules.hold_down,
        };
        self.last = Some(now);
        true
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
/// stands by now, whether it was left so short a time ago that it is not to
/// carry everything again, and its round-trip time, if measured: a silent
/// link has none.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Above {
    pub active: bool,
    pub standby: bool,
    pub left: bool,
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
/// a move leaves may stand by. One not measured is not taken, but goes on
/// doing what it did until one that is takes its place.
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
    let left: Vec<usize> = (0..aboves.len())
        .filter(|at| *at == held || aboves[*at].left)
        .collect();
    let active = match best_but(&left) {
        Some(best) if shorter(best, held) => best,
        _ => held,
    };
    let standing = aboves
        .iter()
        .enumerate()
        .position(|(at, above)| above.standby && at != active);
    let standby = match standing {
        Some(standing) => match best_but(&[active, standing]) {
            Some(best) if shorter(best, standing) => Some(best),
            _ => Some(standing),
        },
        None => best_but(&[active]).or((active != held).then_some(held)),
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
            datagrams_received: sent,
            awaits_answer: false,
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
        reading.awaits_answer = true;
        for _ in 0..3 {
            health.judge(reading, &rules);
        }
        assert!(!health.silent, "750 ms");
        health.judge(reading, &rules);
        assert!(health.silent && health.degrading, "1 s");
        // Anything heard ends it.
        reading.datagrams_received += 1;
        health.judge(reading, &rules);
        assert!(!health.silent);
        // Nothing sent, nothing back: it has nothing to say. Once it has, an
        // answer is given its time.
        reading.awaits_answer = false;
        for _ in 0..40 {
            health.judge(reading, &rules);
        }
        assert!(!health.silent && !health.degrading);
        reading.awaits_answer = true;
        for _ in 0..2 {
            health.judge(reading, &rules);
        }
        assert!(!health.silent, "asked 500 ms ago");
        health.judge(reading, &rules);
        assert!(health.silent);
        // A long path is given four round trips.
        let mut far = Health::default();
        let mut reading = sample(400, 400, 100, 0, 0);
        far.judge(reading, &rules);
        reading.awaits_answer = true;
        for _ in 0..6 {
            far.judge(reading, &rules);
        }
        assert!(!far.silent, "1.5 s of 1.6 s");
        for _ in 0..3 {
            far.judge(reading, &rules);
        }
        assert!(far.silent);
    }

    /// Links that speak every 250 ms and every second, over one line or two.
    /// `heard` says whether the standby is heard from, per sample after the
    /// active link's line broke. Whether it is taken, and after how many.
    fn taken_after(heard: impl Fn(u32) -> bool) -> Option<u32> {
        // It speaks every second: from then on it waits for an answer.
        let asks = |at: u32| at >= 4;
        let rules = HopRules::default();
        let (mut active, mut standby) = (Health::default(), Health::default());
        let mut reading = sample(20, 20, 100, 0, 0);
        let mut far = sample(200, 200, 0, 0, 0);
        for at in 0..20 {
            reading.datagrams_received += 1;
            far.datagrams_received += u64::from(at % 4 == 0);
            active.judge(reading, &rules);
            standby.judge(far, &rules);
        }
        reading.awaits_answer = true;
        (1..40).find(|at| {
            far.datagrams_received += u64::from(heard(*at));
            far.awaits_answer = asks(*at) && !heard(*at / 4 * 4);
            let worn = active.judge(reading, &rules);
            standby.judge(far, &rules);
            worn && standby.promising(&active, &rules)
        })
    }

    #[test]
    fn a_silent_link_is_left_for_one_that_goes_on_being_heard() {
        // However their round-trip times compare.
        let taken = taken_after(|at| at % 4 == 0);
        assert!(taken.is_some_and(|at| at <= 8), "{taken:?}");
    }

    #[test]
    fn a_link_that_carried_voice_is_asked_once_when_it_goes_quiet() {
        let rules = HopRules::default();
        let mut reading = sample(20, 20, 100, 0, 0);
        for in_calls in [true, false] {
            let mut health = Health::default();
            let mut asked = Vec::new();
            for at in 0..20 {
                reading.datagrams_received += u64::from(at < 10);
                health.judge(reading, &rules);
                if health.asks(in_calls, &rules) {
                    asked.push(at);
                }
            }
            let once: &[i32] = if in_calls { &[11] } else { &[] };
            assert_eq!(asked, once);
        }
    }

    #[test]
    fn links_that_fall_silent_together_are_not_changed() {
        assert_eq!(taken_after(|_| false), None);
        // The standby's last word came a little after the active one's.
        assert_eq!(taken_after(|at| at <= 2), None);
        // It is back first, after 5 s: the other one is given the time.
        let taken = taken_after(|at| at >= 20);
        assert!(taken.is_some_and(|at| at >= 25), "{taken:?}");
    }

    #[test]
    fn a_link_is_just_back_until_it_was_heard_for_a_while() {
        let rules = HopRules::default();
        let mut health = Health::default();
        let mut reading = sample(20, 20, 100, 0, 0);
        let mut judge = |health: &mut Health, back: bool, lost: u64| {
            reading.datagrams_received += u64::from(back);
            reading.awaits_answer = !back;
            reading.sent_packets += 50;
            reading.lost_packets += lost;
            health.judge(reading, &rules)
        };
        for _ in 0..12 {
            judge(&mut health, true, 0);
        }
        assert!(!health.just_back());
        for _ in 0..8 {
            judge(&mut health, false, 0);
        }
        assert!(health.silent);
        // The packets of the silence are all found lost now: no reason to
        // hop away from a link that is back.
        assert!(!judge(&mut health, true, 40));
        assert!(!health.silent && health.just_back());
        assert!(!judge(&mut health, true, 0));
        for _ in 0..8 {
            judge(&mut health, true, 0);
        }
        assert!(!health.just_back());
    }

    #[test]
    fn hops_away_from_worn_links_wait_twice_as_long_each_time() {
        let rules = HopRules::default();
        let begun = tokio::time::Instant::now();
        let mut worn = Worn::default();
        // Every link is bad: asked each second for an hour.
        let hops: Vec<u64> = (0..3600)
            .filter(|at| worn.may_hop(begun + Duration::from_secs(*at), &rules))
            .collect();
        assert_eq!(hops[..6], [0, 30, 90, 210, 450, 750]);
        assert_eq!(hops.len(), 4 + (3600 - 450) / 300 + 1);
        // Good for long, then bad: at once, and the waits start anew.
        let later = begun + Duration::from_secs(10_000);
        assert!(worn.may_hop(later, &rules));
        assert!(!worn.may_hop(later + Duration::from_secs(29), &rules));
        assert!(worn.may_hop(later + Duration::from_secs(30), &rules));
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
            left: false,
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
    fn a_silent_link_stays_what_it_is_until_another_is_heard() {
        let silent = |above: Above| Above { rtt: None, ..above };
        let (one, other) = (silent(active(10)), silent(standby(10)));
        let chosen = |active, standby| Chosen {
            active: Some(active),
            standby: Some(standby),
        };
        assert_eq!(choose(&[one, other], BETTER_BY), chosen(0, 1));
        assert_eq!(choose(&[active(10), other], BETTER_BY), chosen(0, 1));
        assert_eq!(
            choose(&[active(10), other, up(90)], BETTER_BY),
            chosen(0, 2)
        );
        // The one that is heard carries; the silent one may be back.
        assert_eq!(choose(&[one, standby(90)], BETTER_BY), chosen(1, 0));
        assert_eq!(choose(&[one, other, up(90)], BETTER_BY), chosen(2, 1));
    }

    #[test]
    fn a_link_just_left_may_stand_by_and_not_carry() {
        let left = |above: Above| Above {
            left: true,
            ..above
        };
        let chosen = |active, standby| Chosen {
            active: Some(active),
            standby: Some(standby),
        };
        assert_eq!(
            choose(&[active(90), left(standby(10))], BETTER_BY),
            chosen(0, 1)
        );
        assert_eq!(choose(&[active(90), left(up(10))], BETTER_BY), chosen(0, 1));
        assert_eq!(
            choose(&[active(90), left(up(10)), up(50)], BETTER_BY),
            chosen(2, 1)
        );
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
