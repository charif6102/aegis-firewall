# syntax=docker/dockerfile:1.7
# Aegis control plane (Spring Boot 3.5, Java 21). Tests run during the build by default.
FROM maven:3.10.2-eclipse-temurin-27 AS build
WORKDIR /src
COPY pom.xml .
RUN mvn -B -q dependency:go-offline
COPY src ./src
ARG RUN_TESTS=true
RUN if [ "$RUN_TESTS" = "true" ]; then mvn -B test; fi && mvn -B -q -DskipTests package

FROM eclipse-temurin:21-jre-alpine
RUN apk upgrade --no-cache   # patched OS packages
RUN addgroup -S -g 10001 aegis && adduser -S -D -H -u 10001 -G aegis aegis && mkdir -p /data && chown 10001:10001 /data
WORKDIR /app
COPY --from=build /src/target/aegis-control-plane.jar /app/app.jar
USER 10001
ENV JAVA_TOOL_OPTIONS="-XX:MaxRAMPercentage=75 -XX:+ExitOnOutOfMemoryError" \
    AEGIS_DB_URL="jdbc:h2:file:/data/controlplane;MODE=PostgreSQL;DATABASE_TO_LOWER=TRUE;DEFAULT_NULL_ORDERING=HIGH"
EXPOSE 8081
HEALTHCHECK --interval=15s --timeout=3s --start-period=40s --retries=3 \
  CMD wget -qO- http://127.0.0.1:8081/actuator/health/liveness || exit 1
ENTRYPOINT ["java", "-jar", "/app/app.jar"]
