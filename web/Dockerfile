# syntax=docker/dockerfile:1.7
# Aegis web: the React app (built with Vite) served by the Node.js BFF. Build context: web/
#   docker build -t aegis-web:0.1.0 web

# 1) React app -> static files
FROM node:26-alpine AS app
WORKDIR /src/app
COPY app/package.json ./
RUN npm install --no-audit --no-fund --loglevel=error
COPY app/ ./
RUN npm run build

# 2) BFF tests (zero runtime dependencies: Node runs the TypeScript directly)
FROM node:26-alpine AS bff-test
WORKDIR /src/bff
COPY bff/ ./
ARG RUN_TESTS=true
RUN if [ "$RUN_TESTS" = "true" ]; then npm test; fi && touch /tested

# 3) runtime: no npm, no build tools, non-root, read-only friendly
FROM node:26-alpine
# Patched OS packages; then remove the package managers the base image ships (npm, npx, corepack,
# yarn): nothing runs them at runtime, and their bundled dependencies are what scanners flag.
RUN apk upgrade --no-cache \
 && rm -rf /usr/local/lib/node_modules /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack \
           /usr/local/bin/yarn /usr/local/bin/yarnpkg /opt/yarn-* \
 && addgroup -S -g 10001 aegis && adduser -S -D -H -u 10001 -G aegis aegis
WORKDIR /app
COPY --from=bff-test /tested /tmp/.tested
COPY bff/package.json ./
COPY bff/src ./src
COPY --from=app /src/app/dist ./public
ENV NODE_ENV=production PORT=3000 STATIC_DIR=/app/public CONTROL_PLANE_URL=http://localhost:8081
USER 10001
EXPOSE 3000
HEALTHCHECK --interval=15s --timeout=3s --start-period=10s --retries=3 \
  CMD wget -qO- http://127.0.0.1:3000/healthz || exit 1
ENTRYPOINT ["node", "--experimental-strip-types", "--no-warnings=ExperimentalWarning", "src/main.ts"]
