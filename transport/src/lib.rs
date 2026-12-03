pub mod peer_service;

pub mod spb {
    pub mod transport {
        pub mod v1 {
            tonic::include_proto!("spb.transport.v1");
        }
    }
}
