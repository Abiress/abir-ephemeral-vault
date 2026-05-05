use abir_ephemeral_vault::EphemeralVault;

fn main() {
    let mut vault = EphemeralVault::new();

    let res = vault.create_payload("demo-tenant", r#"{"account":"1234","balance":9999}"#, 30, true).unwrap();
    println!("Sealed: {}", serde_json::to_string_pretty(&res).unwrap());

    let payload_id = res["payload_id"].as_str().unwrap();
    let token = res["access_token"].as_str().unwrap();

    let out = vault.consume_payload(payload_id, token).unwrap();
    println!("Consumed: {}", serde_json::to_string_pretty(&out).unwrap());

    // Second consume must fail (burned)
    match vault.consume_payload(payload_id, token) {
        Err(e) => println!("Expected error: {e}"),
        Ok(_)  => panic!("Should have been burned"),
    }
}
