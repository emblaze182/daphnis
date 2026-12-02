//! What a panic does to a program.
//!
//! A panic in a task is caught by the runtime, and the program would go on
//! with whatever state the panic left behind. The hook here ends the
//! program instead, unless the program says that it survives a panic on
//! that thread, as the relay does for one of its cores.

/// The environment variable that names the places where a test wants a
/// panic, separated by spaces ([`wanted`]).
pub const TEST_PANIC: &str = "DAPHNIS_TEST_PANIC";

/// From now on a panic is reported as usual, and then ends the program at
/// once (SIGABRT) unless `survives` says, for the name of the thread that
/// panicked, that the program goes on. Call it once, when the program
/// starts.
pub fn install(survives: impl Fn(Option<&str>) -> bool + Send + Sync + 'static) {
    let usual = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        usual(info);
        if !survives(std::thread::current().name()) {
            crate::esay!("a panic: the program ends");
            std::process::abort();
        }
    }));
}

/// [`install`] for a program that survives no panic.
pub fn end_program() {
    install(|_| false);
}

/// For tests of the programs. Returns once a panic is wanted at `place`:
/// the environment names the place ([`TEST_PANIC`]) and SIGUSR1 came. It
/// never returns in a program whose environment does not name the place.
pub async fn wanted(place: &str) {
    let named =
        std::env::var(TEST_PANIC).is_ok_and(|places| places.split(' ').any(|named| named == place));
    if !named {
        return std::future::pending().await;
    }
    let user = tokio::signal::unix::SignalKind::user_defined1();
    match tokio::signal::unix::signal(user) {
        Ok(mut signal) => {
            signal.recv().await;
        }
        Err(_) => std::future::pending().await,
    }
}

/// For tests of the programs: a task that panics when a panic is
/// [`wanted`] at `place`.
pub async fn at(place: String) {
    wanted(&place).await;
    panic!("a test's panic at {place}");
}
