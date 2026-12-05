use fedimint_core::time::UnixTimestamp;
use honggfuzz::fuzz;

fn main() {
    loop {
        fuzz!(|data| { fedimint_fuzz::test_decodable::<UnixTimestamp>(data) });
    }
}
