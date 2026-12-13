//! verify socket setup, cancellation and duplex relay on all paths.
//! run with "plain" to use only the unprivileged splice variants.
#[path = "../tests/support/net.rs"]
mod net;

fn main() -> stellio::Result<()> {
    let plain = std::env::args().nth(1).as_deref() == Some("plain");
    for strategy in stellio::Strategy::ALL.into_iter().take(if plain { 2 } else { 6 }) {
        net::exercise(strategy)?;
        net::burst(strategy)?;
        net::cancel(strategy)?;
        println!("passed {strategy:?}");
    }
    Ok(())
}
