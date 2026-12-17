use dcq::validate_node_id_binding;

#[test]
fn node_id_binding_reject() {
    let err =
        validate_node_id_binding("node-a", "node-b").expect_err("node-id mismatch must hard-stop");
    assert!(format!("{err}").contains("hard-stop"));
}
