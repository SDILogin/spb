FROM rust:1-slim-trixie AS build
WORKDIR /app
COPY . .
RUN cargo build --release -p transport

FROM debian:trixie-slim
COPY --from=build /app/target/release/transport /usr/local/bin/transport
ENV SPB_LISTEN_ADDRESS=0.0.0.0:50051
EXPOSE 50051
CMD ["transport"]
