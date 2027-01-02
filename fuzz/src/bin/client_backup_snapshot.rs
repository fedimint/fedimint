use fedimint_core::backup::ClientBackupSnapshot;
use honggfuzz::fuzz;

fn main() {
    loop {
        fuzz!(|data| { fedimint_fuzz::test_decodable::<ClientBackupSnapshot>(data) });
    }
}
