
FROM node:24-bookworm-slim

WORKDIR /app

COPY package*.json ./

RUN npm ci --omit=dev --no-audit --no-fund

COPY src ./src
COPY views ./views

EXPOSE 3000

CMD ["npm", "start"]


