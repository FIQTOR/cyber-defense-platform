# Runtime image for the Cyber Defense Platform API, worker, and scheduler.
# Scanner binaries are NOT bundled. Install reviewed, pinned tool versions in a
# child image or mount them read-only into /usr/local/bin. See README.md.
FROM node:24-bookworm-slim AS build
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci
COPY tsconfig.json ./
COPY src ./src
RUN npm run build && npm prune --omit=dev

FROM node:24-bookworm-slim AS runtime
ENV NODE_ENV=production
ENV HOME=/tmp
ENV XDG_CACHE_HOME=/tmp/.cache
ENV TMPDIR=/tmp
ENV TRIVY_CACHE_DIR=/app/artifacts/trivy-cache
WORKDIR /app
RUN groupadd --system --gid 10001 cdp \
  && useradd --system --uid 10001 --gid cdp --home-dir /app --shell /usr/sbin/nologin cdp \
  && mkdir -p /app/artifacts /app/workspaces \
  && chown -R cdp:cdp /app
COPY --from=build --chown=cdp:cdp /app/node_modules ./node_modules
COPY --from=build --chown=cdp:cdp /app/dist ./dist
COPY --chown=cdp:cdp package.json package-lock.json ./
COPY --chown=cdp:cdp config ./config
COPY --chown=cdp:cdp data ./data
COPY --chown=cdp:cdp db ./db
COPY --chown=cdp:cdp docker/entrypoint.sh ./docker/entrypoint.sh
RUN chmod 0755 /app/docker/entrypoint.sh
USER cdp
EXPOSE 8080
ENTRYPOINT ["/app/docker/entrypoint.sh"]
