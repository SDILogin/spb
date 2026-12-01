fn main() {
    let protoc = protoc_bin_vendored::protoc_bin_path().unwrap();

    prost_build::Config::new()
        .protoc_executable(protoc)
        .compile_protos(
            &[
                "proto/spb/v1/block.proto",
                "proto/spb/v1/genesis.proto",
                "proto/spb/transfer/v1/transaction.proto",
                "proto/spb/governance/v1/governance.proto",
            ],
            &["proto"],
        )
        .unwrap();

    println!("cargo:rerun-if-changed=proto");
}
