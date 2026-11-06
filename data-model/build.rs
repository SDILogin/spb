fn main() {
    let protoc = protoc_bin_vendored::protoc_bin_path().unwrap();

    prost_build::Config::new()
        .protoc_executable(protoc)
        .compile_protos(
            &["proto/iroha/transaction.proto", "proto/iroha/block.proto"],
            &["proto"],
        )
        .unwrap();

    println!("cargo:rerun-if-changed=proto/iroha/transaction.proto");
}
