use crate::iroha::transfer::v1::TransactionPayload;

pub mod iroha {
    pub mod v1 {
        include!(concat!(env!("OUT_DIR"), "/iroha.v1.rs"));
    }

    pub mod transfer {
        pub mod v1 {
            include!(concat!(env!("OUT_DIR"), "/iroha.transfer.v1.rs"));
        }
    }

    pub mod governance {
        pub mod v1 {
            include!(concat!(env!("OUT_DIR"), "/iroha.governance.v1.rs"));
        }
    }
}

pub fn to_protobuf_bytes(transaction_payload: &TransactionPayload) -> Vec<u8> {
    let mut bytes = Vec::new();
    prost::Message::encode(transaction_payload, &mut bytes).unwrap();
    bytes
}
