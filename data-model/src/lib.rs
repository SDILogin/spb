use crate::iroha::TransactionPayload;

pub mod iroha {
    include!(concat!(env!("OUT_DIR"), "/iroha.rs"));
}

pub fn to_protobuf_bytes(transaction_payload: &TransactionPayload) -> Vec<u8> {
    let mut bytes = Vec::new();
    prost::Message::encode(transaction_payload, &mut bytes).unwrap();
    bytes
}
