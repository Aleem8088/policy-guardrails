# Expected findings: DOCKER-001, DOCKER-002, DOCKER-003, DOCKER-004, DOCKER-005.
FROM node:latest
ENV NODE_ENV=production NPM_TOKEN=npm_abc123
ARG DB_PASSWORD
ADD https://example.com/tools/installer.tar.gz /opt/
WORKDIR /app
COPY . .
RUN npm ci
CMD ["node", "server.js"]
