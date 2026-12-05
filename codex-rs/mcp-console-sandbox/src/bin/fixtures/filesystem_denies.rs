use anyhow::Context;
use anyhow::Result;
use anyhow::ensure;

pub fn run(mut args: impl Iterator<Item = String>) -> Result<()> {
    let read = args.next().context("denied read path")?;
    let write = args.next().context("denied write path")?;
    let allowed = args.next().context("allowed write path")?;
    println!("started");
    ensure!(
        std::fs::read(&read).is_err(),
        "filesystem read denial was reopened"
    );
    ensure!(
        std::fs::write(&write, "escape").is_err(),
        "filesystem write denial was reopened"
    );
    std::fs::write(&allowed, "allowed")?;
    println!("clamped");
    Ok(())
}
