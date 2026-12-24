FROM node:24-bookworm-slim

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends gosu \
    && rm -rf /var/lib/apt/lists/*

COPY package*.json ./
RUN npm ci --omit=dev --no-audit --no-fund

COPY --chown=node:node src ./src
COPY --chown=node:node public ./public

RUN mkdir -p /app/data \
    && chown node:node /app/data \
    && chmod 700 /app/data

ENV NODE_ENV=production HOST=0.0.0.0 PORT=3000 DATABASE_PATH=/app/data/auth.sqlite

USER root

EXPOSE 3000

CMD ["sh","-c","chown node:node /app/data && chmod 700 /app/data && exec gosu node node src/server.js"]
