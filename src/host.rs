//! inspect a worker's CPU and measure system-wide CPU activity.
use std::{fs, io};

/// cache capacity in KiB and maximum frequency in kHz for one logical CPU.
/// zero means unavailable. use the same units when replaying remote samples.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CpuProfile {
    /// size of the L2 cache visible to this CPU, in KiB.
    pub l2_kib: u32,
    /// maximum CPU frequency reported by cpufreq, in kHz.
    pub max_khz: u32,
}

impl CpuProfile {
    /// read the sysfs entries for logical CPU `cpu`.
    /// virtual machines may omit either cache or frequency information.
    pub fn read(cpu: usize) -> io::Result<Self> {
        let base = std::path::PathBuf::from(format!("/sys/devices/system/cpu/cpu{cpu}"));
        fs::metadata(&base)?;
        let l2_kib = fs::read_dir(base.join("cache"))
            .into_iter()
            .flatten()
            .flatten()
            .find_map(|entry| {
                let cache = entry.path();
                // sysfs cache indices need not coincide with the cache level.
                if fs::read_to_string(cache.join("level")).ok()?.trim() != "2" {
                    return None;
                }
                let size = fs::read_to_string(cache.join("size")).ok()?;
                size.trim().strip_suffix('K')?.parse().ok()
            })
            .unwrap_or_default();
        let max_khz = fs::read_to_string(base.join("cpufreq/cpuinfo_max_freq"))
            .ok()
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or_default();
        Ok(Self { l2_kib, max_khz })
    }
}

/// aggregate user, nice, system, irq and softirq ticks across all CPUs.
/// this includes io-wq, local peers and unrelated host activity.
/// idle, iowait and steal are not execution. guest is already in user.
pub fn busy_ticks() -> io::Result<u64> {
    let stats = std::fs::read_to_string("/proc/stat")?;
    let mut values = stats.split_whitespace().skip(1);
    let mut total = 0;
    for column in 0..7 {
        let ticks = values
            .next()
            .and_then(|s| s.parse::<u64>().ok())
            .ok_or_else(|| io::Error::other("missing CPU counters"))?;
        if matches!(column, 0..=2 | 5 | 6) {
            total += ticks;
        }
    }
    Ok(total)
}
