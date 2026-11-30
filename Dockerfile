# syntax=docker/dockerfile:1

FROM eclipse-temurin:21-jdk-alpine AS builder
WORKDIR /workspace

COPY mvnw pom.xml ./
COPY .mvn ./.mvn
RUN chmod +x mvnw && ./mvnw -B dependency:go-offline

COPY src ./src
RUN ./mvnw -B package -DskipTests

FROM eclipse-temurin:21-jre-alpine AS runtime
RUN addgroup -S apilink && adduser -S -G apilink apilink
WORKDIR /app

COPY --from=builder /workspace/target/api-link-*.jar /app/api-link.jar
RUN chown -R apilink:apilink /app

USER apilink

EXPOSE 8080 8081

ENTRYPOINT ["java", "-XX:MaxRAMPercentage=65.0", "-XX:+ExitOnOutOfMemoryError", "-jar", "/app/api-link.jar"]
