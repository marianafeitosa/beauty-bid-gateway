# ==============================
# BUILD NATIVO COM GRAALVM
# ==============================

FROM ghcr.io/graalvm/native-image-community:17 AS build

RUN microdnf install -y findutils \
    && microdnf clean all

WORKDIR /app

COPY .mvn .mvn
COPY mvnw pom.xml ./

RUN chmod +x mvnw

RUN ./mvnw -B dependency:go-offline

COPY src src

ENV NATIVE_IMAGE_OPTIONS="--parallelism=2"

RUN ./mvnw -B -Pnative native:compile -DskipTests


# ==============================
# IMAGEM FINAL
# SEM JVM
# ==============================

FROM debian:bookworm-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
       ca-certificates \
       libzstd1 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY --from=build /app/target/api-gateway /app/api-gateway

EXPOSE 8080

ENTRYPOINT ["/app/api-gateway"]