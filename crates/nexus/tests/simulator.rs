use std::process::Command;

use serde_json::Value;

fn trace() -> Vec<u8> {
    let output = Command::new(env!("CARGO_BIN_EXE_nexus"))
        .args([
            "sim",
            "run",
            "--scenario",
            "five-node-partition",
            "--seed",
            "42",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    output.stdout
}

#[test]
fn five_node_partition_replays_identically() {
    let first = trace();
    let second = trace();
    assert_eq!(first, second);
    let result: Value = serde_json::from_slice(&first).unwrap();
    assert_eq!(result["recipient_copies"], 1);
    assert_eq!(result["delivered"], true);
    assert!(result["dropped_packets"].as_u64().unwrap() > 0);
}
