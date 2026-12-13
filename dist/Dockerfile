# docker build -t cfnrs . && docker run --rm -v "$PWD:/w" -w /w cfnrs template.yaml
FROM rust:1.97-alpine AS build
RUN apk add --no-cache musl-dev
WORKDIR /src
COPY . .
RUN cargo build --release --locked && strip target/release/cfnrs

FROM scratch
COPY --from=build /src/target/release/cfnrs /cfnrs
ENTRYPOINT ["/cfnrs"]
