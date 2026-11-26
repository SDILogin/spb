fn main() {
    let protoc = protoc_bin_vendored::protoc_bin_path().unwrap();

    prost_build::Config::new()
        .protoc_executable(protoc)
        .compile_protos(
            &[
                "proto/iroha/v1/block.proto",
                "proto/iroha/v1/genesis.proto",
                "proto/iroha/transfer/v1/transaction.proto",
                "proto/iroha/governance/v1/governance.proto",
            ],
            &["proto"],
        )
        .unwrap();

    println!("cargo:rerun-if-changed=proto");
}
