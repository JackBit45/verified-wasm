//! Hardware Linux `perf_event_open` (`instructions:u`) & Pinned-Core Cycle Counter,
//! with automatic fallback on hypervisors / GitHub Actions CI VMs that virtualize PMU counters.


#[repr(C)]
#[derive(Default)]
struct PerfEventAttr {
    type_: u32,
    size: u32,
    config: u64,
    sample_period_or_freq: u64,
    sample_type: u64,
    read_format: u64,
    flags: u64,
    wakeup_events: u32,
    bp_type: u32,
    bp_addr_or_config1: u64,
    bp_len_or_config2: u64,
    branch_sample_type: u64,
    sample_regs_user: u64,
    sample_stack_user: u32,
    clockid: i32,
    sample_regs_intr: u64,
    aux_watermark: u32,
    sample_max_stack: u16,
    __reserved_2: u16,
}

const PERF_TYPE_HARDWARE: u32 = 0;
const PERF_COUNT_HW_INSTRUCTIONS: u64 = 1;
const PERF_EVENT_IOC_RESET: libc::c_ulong = 0x2403;
const PERF_EVENT_IOC_ENABLE: libc::c_ulong = 0x2400;
const PERF_EVENT_IOC_DISABLE: libc::c_ulong = 0x2401;

pub struct UserInsnCounter {
    fd: i32,
}

impl UserInsnCounter {
    pub fn try_open() -> Option<Self> {
        #[cfg(target_os = "linux")]
        unsafe {
            let mut attr = PerfEventAttr {
                type_: PERF_TYPE_HARDWARE,
                size: std::mem::size_of::<PerfEventAttr>() as u32,
                config: PERF_COUNT_HW_INSTRUCTIONS,
                // bit 0 = disabled (1), bit 5 = exclude_kernel (32), bit 6 = exclude_hv (64)
                flags: 1 | 32 | 64,
                ..Default::default()
            };
            let fd = libc::syscall(
                libc::SYS_perf_event_open,
                &mut attr as *mut PerfEventAttr,
                0i32,
                -1i32,
                -1i32,
                0usize,
            ) as i32;
            if fd >= 0 {
                return Some(Self { fd });
            }
        }
        None
    }

    pub fn measure<F: FnMut()>(&self, mut f: F) -> Option<u64> {
        unsafe {
            if libc::ioctl(self.fd, PERF_EVENT_IOC_RESET, 0) < 0 {
                return None;
            }
            if libc::ioctl(self.fd, PERF_EVENT_IOC_ENABLE, 0) < 0 {
                return None;
            }
            f();
            if libc::ioctl(self.fd, PERF_EVENT_IOC_DISABLE, 0) < 0 {
                return None;
            }
            let mut count: u64 = 0;
            let n = libc::read(
                self.fd,
                &mut count as *mut u64 as *mut libc::c_void,
                std::mem::size_of::<u64>(),
            );
            if n == std::mem::size_of::<u64>() as isize {
                Some(count)
            } else {
                None
            }
        }
    }
}

impl Drop for UserInsnCounter {
    fn drop(&mut self) {
        if self.fd >= 0 {
            unsafe {
                libc::close(self.fd);
            }
        }
    }
}

pub fn pin_current_thread_to_core(core_id: usize) -> bool {
    #[cfg(target_os = "linux")]
    unsafe {
        let mut set: libc::cpu_set_t = std::mem::zeroed();
        libc::CPU_ZERO(&mut set);
        libc::CPU_SET(core_id, &mut set);
        libc::sched_setaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &set) == 0
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = core_id;
        false
    }
}

#[inline(always)]
pub fn rdtsc_cycles() -> u64 {
    #[cfg(target_arch = "x86_64")]
    unsafe {
        let mut aux: u32 = 0;
        core::arch::x86_64::__rdtscp(&mut aux)
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos() as u64).unwrap_or(0)
    }
}

pub fn median_u64(mut samples: Vec<u64>) -> u64 {
    if samples.is_empty() {
        return 0;
    }
    samples.sort_unstable();
    samples[samples.len() / 2]
}
