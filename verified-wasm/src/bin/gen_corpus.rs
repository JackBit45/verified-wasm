use std::fs;
use std::path::Path;
use verified_wasm::workloads::{
    WAT_ADLER32, WAT_ADVERSARIAL_TRAPS, WAT_BLAKE2S, WAT_FIB_FACT,
};

fn main() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().join("corpus");
    fs::create_dir_all(root.join("adversarial")).unwrap();

    fs::write(root.join("fib_fact.wasm"), wat::parse_str(WAT_FIB_FACT).unwrap()).unwrap();
    fs::write(root.join("adler32.wasm"), wat::parse_str(WAT_ADLER32).unwrap()).unwrap();
    fs::write(root.join("blake2s.wasm"), wat::parse_str(WAT_BLAKE2S).unwrap()).unwrap();
    fs::write(
        root.join("adversarial/traps.wasm"),
        wat::parse_str(WAT_ADVERSARIAL_TRAPS).unwrap(),
    )
    .unwrap();

    // Malformed / adversarial rejection `.wasm` binaries
    fs::write(
        root.join("adversarial/overlong_leb128_6byte.wasm"),
        [
            0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00,
            0x01, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00,
        ],
    )
    .unwrap();
    fs::write(
        root.join("adversarial/highbit_leb128_5th_byte.wasm"),
        [
            0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00,
            0x01, 0x80, 0x80, 0x80, 0x80, 0x10, 0x00,
        ],
    )
    .unwrap();
    fs::write(
        root.join("adversarial/stack_underflow.wasm"),
        [
            0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00,
            0x01, 0x05, 0x01, 0x60, 0x00, 0x01, 0x7F, // () -> i32
            0x03, 0x02, 0x01, 0x00,
            0x0A, 0x05, 0x01, 0x03, 0x00, 0x6A, 0x0B, // i32.add with empty stack!
        ],
    )
    .unwrap();

    println!("Generated compiled .wasm corpus in {}", root.display());
}
