use std::io::Error;

fn main() -> Result<(), Error> {
    let mut config = tonic_prost_build::Config::new();
    config.protoc_executable(protoc_bin_vendored::protoc_bin_path().unwrap());

    tonic_prost_build::configure().compile_with_config(
        config,
        &["proto/spb/transport/v1/peer.proto"],
        &["proto", "../data-model/proto"],
    )
}
