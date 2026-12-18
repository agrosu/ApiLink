# syntax=docker/dockerfile:1

FROM eclipse-temurin:21-jdk-alpine AS builder
WORKDIR /workspace

COPY mvnw pom.xml ./
COPY apilink-core/pom.xml ./apilink-core/pom.xml
COPY apilink-server/pom.xml ./apilink-server/pom.xml
COPY .mvn ./.mvn
RUN chmod +x mvnw && ./mvnw -B dependency:go-offline

COPY apilink-core/src ./apilink-core/src
COPY apilink-server/src ./apilink-server/src
RUN ./mvnw -B -pl apilink-server -am package -DskipTests \
    && find /workspace/apilink-server/target -maxdepth 1 -name 'apilink-server-*.jar' ! -name '*-plain.jar' -exec cp {} /workspace/app.jar \;

FROM eclipse-temurin:21-jre-alpine AS runtime
RUN addgroup -S apilink && adduser -S -G apilink apilink
WORKDIR /app

COPY --from=builder /workspace/app.jar /app/api-link.jar
RUN chown -R apilink:apilink /app

USER apilink

EXPOSE 8080 8081

HEALTHCHECK --interval=30s --timeout=3s --start-period=20s --retries=3 \
    CMD wget -qO- http://127.0.0.1:8081/actuator/health/readiness > /dev/null || exit 1

ENTRYPOINT ["java", "-XX:MaxRAMPercentage=65.0", "-XX:+ExitOnOutOfMemoryError", "-jar", "/app/api-link.jar"]
