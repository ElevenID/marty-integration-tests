# syntax=docker/dockerfile:1.7
# Use the pinned EUDI Wallet Kit JVM libraries with the same Ubuntu release
# and Java version in the builder and runtime images.
FROM scratch AS gradle-distribution
ADD --checksum=sha256:f397b287023acdba1e9f6fc5ea72d22dd63669d59ed4a289a29b1a76eee151c6 https://downloads.gradle.org/distributions/gradle-8.11.1-bin.zip /gradle.zip

FROM eclipse-temurin:17.0.19_10-jdk-resolute@sha256:aa054b9447593e57e12342cd3843b933470aefc00d5ca2c6fd7295b77f07e0d4 AS builder
WORKDIR /opt
RUN --mount=type=bind,from=gradle-distribution,source=/gradle.zip,target=/tmp/gradle.zip,readonly \
    jar xf /tmp/gradle.zip && chmod 0755 /opt/gradle-8.11.1/bin/gradle
ENV PATH="/opt/gradle-8.11.1/bin:$PATH"

WORKDIR /build
COPY build.gradle.kts settings.gradle.kts gradle.lockfile ./
COPY gradle/ gradle/
COPY src/ src/
RUN --mount=type=cache,id=marty-eudi-gradle-8.11.1,target=/root/.gradle,sharing=locked \
    gradle installDist --no-daemon

FROM eclipse-temurin:17.0.19_10-jre-resolute@sha256:0ebe2eb7659db4272e7657142d6fc63f76754f3075ed0081c941705e0d069ae6
WORKDIR /app
COPY --from=builder /build/build/install/eudi-wallet-harness/ ./

ENV PORT=9090
EXPOSE 9090

HEALTHCHECK --interval=10s --timeout=5s --retries=3 --start-period=30s \
    CMD curl -sf http://localhost:9090/health || exit 1

ENTRYPOINT ["./bin/eudi-wallet-harness"]
