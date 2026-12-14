FROM rust:1.88-bookworm AS builder
WORKDIR /src
COPY . .
RUN cargo build --release -p limes-cli

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=builder /src/target/release/limes /usr/local/bin/limes
USER nonroot:nonroot
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/limes"]
CMD ["--version"]
