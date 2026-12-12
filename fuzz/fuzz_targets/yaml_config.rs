//! Any text as a kernel config or a policy file: refused or parsed, never a
//! crash.
#![no_main]

use libfuzzer_sys::fuzz_target;
use vak::kernel::KernelConfig;
use vak::policy::enforcer::PolicySet;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let _ = serde_saphyr::from_str::<KernelConfig>(text);
    let _ = serde_saphyr::from_str::<PolicySet>(text);
});
