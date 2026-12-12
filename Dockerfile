# The build output is a single platform-independent JS bundle, so build it on
# the runner's native platform instead of under QEMU emulation.
FROM --platform=$BUILDPLATFORM node:24.22.3-alpine AS builder
WORKDIR /app

COPY package*.json ./
RUN npm ci

COPY src ./src
COPY public ./public

RUN npm run build:node

FROM node:24.22.3-alpine AS runner
WORKDIR /app

ENV NODE_ENV=production
ENV PORT=8787

COPY --from=builder /app/dist ./dist
COPY public ./public

EXPOSE 8787

CMD ["node", "dist/node-server.cjs"]
