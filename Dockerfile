# syntax=docker/dockerfile:1
FROM node:20-slim
WORKDIR /srv/forge-gateway

COPY package.json package-lock.json ./
RUN npm ci

# The code looks for ../../forge-contracts/proto, so we put the contracts exactly there
COPY --from=contracts /proto /srv/forge-contracts/proto
COPY . .

RUN mkdir /data && chown node /data
USER node
CMD ["npx", "tsx", "src/server.ts"]